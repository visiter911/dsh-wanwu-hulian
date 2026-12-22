/**
 * S1 end-to-end: a real isolated TLS listener, a real device key pair, and a real
 * unary forward through a stub gateway.
 *
 * What this proves, in the same order a phone would:
 *   pairing records a key -> a challenge signature yields a ticket -> the ticket
 *   authorizes one whitelisted call -> a non-whitelisted endpoint never reaches
 *   the gateway -> a replayed nonce and a foreign device both fail.
 */

import { readFileSync } from 'node:fs'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { Agent, request as httpsRequest } from 'node:https'
import { pathToFileURL } from 'node:url'

// 桌面版 DSH 的安装目录：由环境变量 DSH_INSTALL_DIR 指定，缺省按 Windows 常见位置拼。
// （开源脱敏：原先硬编码了作者本机的 C:/Users/<name>/AppData/... 路径。）
const DSH_INSTALL = process.env.DSH_INSTALL_DIR
  ?? join(process.env.LOCALAPPDATA ?? join(process.env.USERPROFILE ?? '.', 'AppData', 'Local'), 'Programs', 'DeepSeek Harness', 'resources', 'app', 'dsh')
const DSH_MODULES = DSH_INSTALL + '/node_modules'
const BRIDGE = process.env.DSH_REPO_DIR
  ? join(process.env.DSH_REPO_DIR, 'lan-bridge')
  : new URL('..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')
const load = specifier => import(pathToFileURL(DSH_MODULES + specifier).href)
const loadBridge = path => import(pathToFileURL(BRIDGE + path).href)

let failures = 0
function check(condition, what) {
  if (condition) console.log('  ok  ' + what)
  else { failures += 1; console.log('  FAIL ' + what) }
}

const identity = await loadBridge('/src/identity.js')
const policyModule = await loadBridge('/src/policy.js')
const stateModule = await loadBridge('/src/state.js')
const bridge = await loadBridge('/index.js')

const { Context } = await load('/@deepseek-ai/cordis/lib/index.js')
const WebServer = (await load('/@deepseek-ai/dsh-host-webserver/lib/index.js')).default

const home = await mkdtemp(join(tmpdir(), 'lan-bridge-e2e-'))
const tlsDir = join(home, 'tls')
await mkdir(tlsDir, { recursive: true })

const cnf = [
  '[req]', 'distinguished_name = dn', 'x509_extensions = v3', 'prompt = no', '',
  '[dn]', 'CN = dsh-lan-bridge', '',
  '[v3]', 'basicConstraints = critical,CA:FALSE',
  'keyUsage = critical,digitalSignature,keyEncipherment',
  'subjectAltName = IP:127.0.0.1', '',
].join('\n')
await writeFile(join(home, 'openssl.cnf'), cnf, 'utf8')
const gen = spawnSync('C:/Program Files/Git/usr/bin/openssl.exe', [
  'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
  '-keyout', join(tlsDir, 'key.pem'), '-out', join(tlsDir, 'cert.pem'),
  '-days', '30', '-config', join(home, 'openssl.cnf'),
], { encoding: 'utf8' })
check(gen.status === 0, '测试证书已生成（自签，SAN=127.0.0.1）')

const ctx = new Context()
const bridgeScope = ctx.isolate('webServer')
await bridgeScope.plugin(WebServer, {
  host: '127.0.0.1',
  port: 0,
  tls: { certFile: join(tlsDir, 'cert.pem'), keyFile: join(tlsDir, 'key.pem') },
}).await()

const server = bridgeScope.webServer
const port = server.port
check(port > 0, '桥接监听器已绑定端口 ' + String(port))
check(ctx.webServer === undefined, '主 Context 上没有第二个 webServer（隔离生效）')

const state = bridge.createBridgeState({
  paths: stateModule.statePaths(home),
  log: message => { received.push(message) },
})
const received = []
await bridge.loadBridgeState(state)
check(state.policy.allow.length === policyModule.DEFAULT_ALLOW.length, '默认白名单已加载')

const invoked = []
const gateway = {
  async invoke({ namespace, method, args }) {
    invoked.push(namespace + '/' + method)
    return { ok: true, echoed: namespace + '/' + method, args }
  },
}
const imported = []
const persistence = {
  async create(header) {
    imported.push('create:' + header.id)
    const store = { events: [] }
    return {
      async append(events) { imported.push('append:' + String(events.length)); store.events.push(...events) },
      async flush() { imported.push('flush') },
      async close() { imported.push('close') },
    }
  },
}
const disposers = bridge.mountBridgeRoutes(server, state, { pairingEnabled: true, gateway, persistence })
check(disposers.length === 5, '五条桥接路由已注册')

const agent = new Agent({ ca: await readFile(join(tlsDir, 'cert.pem')) })
function postTls(path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const data = Buffer.from(JSON.stringify(body), 'utf8')
    const req = httpsRequest({
      host: '127.0.0.1', port, path, method: 'POST', agent,
      headers: { 'content-type': 'application/json', 'content-length': String(data.length), ...headers },
    }, res => {
      const chunks = []
      res.on('data', chunk => chunks.push(chunk))
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8')
        let json
        try { json = JSON.parse(text) } catch { json = undefined }
        resolve({ status: res.statusCode, json, text })
      })
    })
    req.on('error', reject)
    req.end(data)
  })
}

// ---- 配对 ----
const device = identity.generateDeviceKeyPair()
check(device.publicKeyText.length === 44, '设备公钥为 44 字符 base64（32 字节 raw）')

const paired = await postTls(bridge.PAIR_PATH, { deviceId: 'phone-e2e', pubKey: device.publicKeyText, name: 'E2E' })
check(paired.status === 200 && paired.json.ok === true, '配对成功')
check(state.peers.peers.length === 1, '配对写入内存状态')
check((await stateModule.readPeers(state.paths.peers)).peers.length === 1, '配对已落盘到 peers.json')

const badPair = await postTls(bridge.PAIR_PATH, { deviceId: 'phone-bad', pubKey: 'bm90LWEta2V5' })
check(badPair.status === 400 && badPair.json.error === 'invalid-pubkey', '非法公钥被拒')

// ---- 鉴权 ----
const challenge = await postTls(bridge.AUTH_PATH, { deviceId: 'phone-e2e' })
check(challenge.status === 200 && typeof challenge.json.nonce === 'string', '第一步拿到 nonce')

const signature = identity.signNonce(challenge.json.nonce, device.privateKey)
const authed = await postTls(bridge.AUTH_PATH, {
  deviceId: 'phone-e2e', nonce: challenge.json.nonce, signature,
})
check(authed.status === 200 && authed.json.ok === true, '第二步签名校验通过')
check(typeof authed.json.ticket === 'string' && authed.json.ticket.length > 0, '签发 ticket')
check(authed.json.scopes.includes('session/messages'), 'ticket 带 scopes')

const replay = await postTls(bridge.AUTH_PATH, {
  deviceId: 'phone-e2e', nonce: challenge.json.nonce, signature,
})
check(replay.status === 403 && replay.json.error === 'nonce-expired', '同一 nonce 重放被拒')

const unknown = await postTls(bridge.AUTH_PATH, { deviceId: 'phone-ghost' })
check(unknown.status === 403 && unknown.json.error === 'unknown-device', '未配对设备拿不到 nonce')

// ---- 调用 ----
const headers = { 'x-bridge-ticket': authed.json.ticket, 'x-bridge-device': 'phone-e2e' }
const allowed = await postTls(bridge.RPC_PATH, { rpcId: 'r1', endpoint: 'session/messages', args: { request: {} } }, headers)
check(allowed.status === 200 && allowed.json.ok === true, '白名单端点转发成功')
check(invoked.includes('session/messages'), '网关确实收到该调用')

const forbidden = await postTls(bridge.RPC_PATH, { rpcId: 'r2', endpoint: 'shell/run', args: { command: 'whoami' } }, headers)
check(forbidden.status === 403 && forbidden.json.error === 'forbidden', 'shell/run 被拒')
check(invoked.includes('shell/run') === false, '被拒端点在网关侧零命中')

const noTicket = await postTls(bridge.RPC_PATH, { rpcId: 'r3', endpoint: 'session/list', args: {} })
check(noTicket.status === 401, '不带 ticket 被拒')

const foreignTicket = await postTls(bridge.RPC_PATH, { rpcId: 'r4', endpoint: 'session/list', args: {} },
  { 'x-bridge-ticket': authed.json.ticket, 'x-bridge-device': 'phone-other' })
check(foreignTicket.status === 401, '别的设备用不了这张 ticket')

// ---- 会话导入 ----
const importing = await postTls(bridge.IMPORT_PATH, {
  logText: readFileSync(new URL('../fixtures/phone-session.jsonl', import.meta.url), 'utf8'),
  cwd: process.env.USERPROFILE ?? tmpdir(),
  sessionId: 'session-bridge-import',
}, headers)
check(importing.status === 200 && importing.json.ok === true, '会话导入成功')
check(importing.json.eventCount === 15, '导入 15 条事件')
check(imported.includes('flush'), '导入走了 flush（durability barrier）')

const importNoAuth = await postTls(bridge.IMPORT_PATH, { logText: '', cwd: process.env.USERPROFILE ?? tmpdir() })
check(importNoAuth.status === 401, '无 ticket 不能导入会话')

// ---- 撤销 ----
stateModule.revokePeer(state.peers, 'phone-e2e')
const afterRevoke = await postTls(bridge.RPC_PATH, { rpcId: 'r5', endpoint: 'session/list', args: {} }, headers)
check(afterRevoke.status === 401 && afterRevoke.json.error === 'revoked', '撤销后 ticket 立即失效')

for (const dispose of disposers) dispose()
await ctx.fiber.dispose()
await rm(home, { recursive: true, force: true })
console.log(failures === 0 ? 'PASS' : 'FAIL ' + String(failures))
if (failures !== 0) process.exitCode = 1
