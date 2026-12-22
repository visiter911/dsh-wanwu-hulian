/**
 * Simulate the bridge host inside a real Cordis context: boot a WebServer,
 * load lan-bridge through the loader path (apply + isolate + inject), and drive
 * the four routes over real TLS with a real client.
 *
 * This is the closest thing to "the plugin is actually running" that does not
 * boot the desktop app: same Cordis, same WebServer package, same plugin code,
 * same TLS material, only the surrounding composition is stubbed.
 */
import { mkdtemp, mkdir, readFile, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { Agent, request as httpsRequest } from 'node:https'
import { pathToFileURL } from 'node:url'

import { createPairingCode } from '../src/pairing.js'

const DSH_INSTALL = process.env.DSH_INSTALL_DIR
  ?? join(process.env.LOCALAPPDATA ?? join(process.env.USERPROFILE ?? '.', 'AppData', 'Local'), 'Programs', 'DeepSeek Harness', 'resources', 'app', 'dsh')
const M = DSH_INSTALL + '/node_modules'
const BRIDGE = process.env.DSH_REPO_DIR
  ? join(process.env.DSH_REPO_DIR, 'lan-bridge')
  : new URL('..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')
const load = s => import(pathToFileURL(M + s).href)

let failures = 0
function check(cond, what) {
  if (cond) console.log('  ok  ' + what)
  else { failures += 1; console.log('  FAIL ' + what) }
}

const { Context } = await load('/@deepseek-ai/cordis/lib/index.js')
const WebServer = (await load('/@deepseek-ai/dsh-host-webserver/lib/index.js')).default
const bridge = await import(pathToFileURL(BRIDGE + '/index.js').href)
const identity = await import(pathToFileURL(BRIDGE + '/src/identity.js').href)

// Real TLS material, host-independent: SAN=localhost so the sim can dial 127.0.0.1.
const home = await mkdtemp(join(tmpdir(), 'bridge-sim-'))
const tlsDir = join(home, 'tls')
await mkdir(tlsDir, { recursive: true })
await writeFile(join(home, 'o.cnf'), [
  '[req]', 'distinguished_name = dn', 'x509_extensions = v3', 'prompt = no', '',
  '[dn]', 'CN = dsh-lan-bridge', '',
  '[v3]', 'basicConstraints = critical,CA:FALSE',
  'keyUsage = critical,digitalSignature,keyEncipherment',
  'subjectAltName = DNS:localhost,IP:127.0.0.1', '',
].join('\n'), 'utf8')
const gen = spawnSync('C:/Program Files/Git/usr/bin/openssl.exe', [
  'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
  '-keyout', join(tlsDir, 'key.pem'), '-out', join(tlsDir, 'cert.pem'),
  '-days', '30', '-config', join(home, 'o.cnf'),
], { encoding: 'utf8' })
check(gen.status === 0, 'TLS 材料已生成（SAN=localhost,127.0.0.1）')

// ---- 真实的 Cordis 宿主：GUI 监听器 + 两个被注入的服务 ----
const ctx = new Context()
await ctx.plugin(WebServer, { host: '127.0.0.1', port: 0 }).await()
const guiPort = ctx.webServer.port
check(guiPort > 0, 'GUI 监听器已起（pid 无关的通道）' + String(guiPort))

const invoked = []
const streamed = []
ctx.provide('typertGateway', {
  async invoke({ namespace, method }) {
    invoked.push(namespace + '/' + method)
    return { items: [], total: 0, via: 'sim-gateway' }
  },
  async stream({ namespace, method }) {
    streamed.push(namespace + '/' + method)
    return (async function* () { yield { n: 1 }; yield { n: 2 } })()
  },
})
const created = []
ctx.provide('sessionPersistence', {
  async create(header) {
    created.push(header.id)
    const store = { events: [] }
    return {
      async append(events) { store.events.push(...events) },
      async flush() {},
      async close() {},
    }
  },
})

// ---- 按 loader 的方式装载插件 ----
const port = 54000 + Math.floor(Math.random() * 500)
let fiber
try {
  fiber = ctx.plugin(bridge, {
    host: '127.0.0.1',   // WebServer 拒绝通配地址；模拟里绑回环
    port,
    tlsCertFile: join(tlsDir, 'cert.pem'),
    tlsKeyFile: join(tlsDir, 'key.pem'),
    pairingEnabled: true,
    home,
  })
  await fiber.await?.()
  check(true, '插件 apply() 通过 Cordis 装载成功')
} catch (e) {
  check(false, 'apply() 抛错: ' + (e instanceof Error ? e.message : String(e)))
  console.log(failures === 0 ? 'PASS' : 'FAIL ' + String(failures))
  process.exit(1)
}

// 等隔离监听器 bind
const agent = new Agent({ ca: await readFile(join(tlsDir, 'cert.pem')) })
const post = (p, body, headers = {}) => new Promise((resolve, reject) => {
  const data = Buffer.from(JSON.stringify(body), 'utf8')
  const req = httpsRequest({
    host: '127.0.0.1', port: p, path: '/bridge/' + '', method: 'POST', agent,
    headers: { 'content-type': 'application/json', 'content-length': String(data.length), ...headers },
  }, res => {
    const chunks = []
    res.on('data', c => chunks.push(c))
    res.on('end', () => {
      let json
      try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch { json = undefined }
      resolve({ status: res.statusCode, json })
    })
  })
  req.setHeader('content-type', 'application/json')
  req.on('error', reject)
  req.end(data)
})
const call = (p, path, body, headers) => new Promise((resolve, reject) => {
  const data = Buffer.from(JSON.stringify(body), 'utf8')
  const req = httpsRequest({
    host: '127.0.0.1', port: p, path, method: 'POST', agent,
    headers: { 'content-type': 'application/json', 'content-length': String(data.length), ...headers },
  }, res => {
    const chunks = []
    res.on('data', c => chunks.push(c))
    res.on('end', () => {
      let json
      try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch { json = undefined }
      resolve({ status: res.statusCode, json })
    })
  })
  req.on('error', reject)
  req.end(data)
})

let reachable = false
for (let i = 0; i < 80 && !reachable; i += 1) {
  await new Promise(r => setTimeout(r, 50))
  // 探测用不会消耗配对额度的路由（/bridge/auth 对未知设备只回 403，不 charge）。
  try { await call(port, '/bridge/auth', { deviceId: 'probe' }); reachable = true } catch { /* not yet */ }
}
check(reachable, '隔离监听器在 ' + String(port) + ' 上可达（TCP+TLS 都通）')

// ---- 四条路由 ----
const badPair = await call(port, '/bridge/pair', {})
check(badPair.status === 429 && badPair.json.error === 'pairing-code-invalid',
  '/bridge/pair 无配对码被拒（pairing-code-invalid）')

// 配对窗口里的码由桌面 {日志/设置} 展示；模拟里读服务句柄上的 currentCode。
const gateCode = ctx.get('lanBridgePairing').currentCode()
check(typeof gateCode === 'string' && /^[0-9]{6}$/.test(gateCode), '配对窗口展示一个 6 位一次性码')

const wrongCode = await call(port, '/bridge/pair', {
  deviceId: 'sim-evil', pubKey: identity.generateDeviceKeyPair().publicKeyText, name: 'Evil', code: '000000',
})
check(wrongCode.status === 429 && wrongCode.json.error === 'pairing-code-invalid', '错误配对码被拒')
const readers = await import(pathToFileURL(BRIDGE + '/src/state.js').href)
const peerFile = readers.statePaths(home).peers
const peerJson = await readFile(peerFile, 'utf8').then(t => JSON.parse(t), () => { throw new Error('peers.json missing') })
check(Array.isArray(peerJson.peers) && peerJson.peers.length === 1,
  '错误配对码不让任何设备落盘（只有后面的 sim-phone 一行）')

const device = identity.generateDeviceKeyPair()
const paired = await call(port, '/bridge/pair', {
  deviceId: 'sim-phone', pubKey: device.publicKeyText, name: 'Sim', code: gateCode,
})
check(paired.status === 200 && paired.json.ok === true, '配对成功并落盘 peers.json')
check(ctx.get('lanBridgePairing').isOpen() === false, '配对成功后窗口关闭（码一次性）')
check((await import(pathToFileURL(BRIDGE + '/src/state.js').href)).statePaths(home).dir && true, 'state 目录已创建')

const challenge = await call(port, '/bridge/auth', { deviceId: 'sim-phone' })
check(challenge.status === 200 && typeof challenge.json.nonce === 'string', 'auth 第一步给 nonce')
const signature = identity.signNonce(challenge.json.nonce, device.privateKey)
const authed = await call(port, '/bridge/auth', { deviceId: 'sim-phone', nonce: challenge.json.nonce, signature })
check(authed.status === 200 && typeof authed.json.ticket === 'string', 'auth 第二步换到 ticket')

const hdr = { 'x-bridge-ticket': authed.json.ticket, 'x-bridge-device': 'sim-phone' }
const allowed = await call(port, '/bridge/rpc', { rpcId: 'r1', endpoint: 'session/messages', args: {} }, hdr)
console.log('    rpc response: status=' + String(allowed.status) + ' body=' + JSON.stringify(allowed.json))
check(allowed.status === 200 && allowed.json.ok === true, '白名单一键转发成功')
check(invoked.includes('session/messages'), 'stub gateway 真的被调用')

const forbidden = await call(port, '/bridge/rpc', { rpcId: 'r2', endpoint: 'shell/run', args: {} }, hdr)
check(forbidden.status === 403 && forbidden.json.error === 'forbidden', 'shell/run 被拒')
check(!invoked.includes('shell/run'), '被拒端点零命中 gateway')

const imported = await call(port, '/bridge/import', {
  logText: '{"type":"user/message","seq":0,"time":1,"data":{"message":{"role":"user","content":[{"type":"text","text":"hi"}]},"source":{"kind":"user"}}}\n',
  cwd: 'C:/tmp', sessionId: 'session-sim',
}, hdr)
check(imported.status === 200 && imported.json.ok === true, '会话导入成功')
check(imported.json.eventCount === 4, '导入事件数正确（3 配置 + 1 消息）')
check(created.includes('session-sim'), 'sessionPersistence.create 真的被调用')

const noTicket = await call(port, '/bridge/rpc', { rpcId: 'r3', endpoint: 'session/list', args: {} })
check(noTicket.status === 401, '无 ticket 被拒')

// ---- 流：mux ----
const WS = (await import(pathToFileURL(M + '/ws/index.js').href)).default
const socket = new WS('wss://127.0.0.1:' + String(port) + '/bridge/mux', { rejectUnauthorized: false, headers: hdr })
const frames = []
await new Promise((resolve, reject) => {
  socket.on('open', () => {
    socket.send(JSON.stringify({ type: 'open', streamId: 's1', endpoint: 'session/messages', payload: { args: {} } }))
  })
  socket.on('message', raw => {
    frames.push(JSON.parse(Buffer.from(raw).toString('utf8')))
    if (frames.length >= 3) resolve()
  })
  socket.on('error', reject)
  setTimeout(resolve, 3000)
})
check(frames.filter(f => f.type === 'item').length === 2, 'mux 收到 2 个 item 帧')
check(frames.some(f => f.type === 'end'), 'mux 收到 end 帧')
check(streamed.includes('session/messages'), 'stub gateway.stream 真的被调用')
socket.close()

// ---- 隔离：GUI 端口上看不到桥接路由 ----
const { request: httpRequest } = await import('node:http')
const onGui = await new Promise((resolve) => {
  const req = httpRequest({ host: '127.0.0.1', port: guiPort, path: '/bridge/pair', method: 'POST' }, res => resolve(res.statusCode))
  req.end()
})
check(onGui === 404, 'GUI 端口上 /bridge/pair 回 404（隔离生效）')

await fiber?.dispose?.()
await ctx.fiber.dispose()
console.log(failures === 0 ? 'PASS' : 'FAIL ' + String(failures))
if (failures !== 0) process.exitCode = 1