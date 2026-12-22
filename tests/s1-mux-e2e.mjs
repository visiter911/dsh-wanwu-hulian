/**
 * S1 mux end-to-end: the fourth wire route — WS /bridge/mux — over the same
 * isolated TLS listener and the same ticket, against a stub streaming gateway.
 *
 * What this proves, in the order a phone would exercise it:
 *   pairing + signature yields a ticket -> a real wss handshake carrying that
 *   ticket is accepted -> one whitelisted stream forwards its items and ends ->
 *   a non-whitelisted endpoint answers open-failed and never reaches the gateway
 *   -> a handshake without a ticket is refused before any upgrade -> a cancel
 *   frame ends exactly that upstream iterator -> a dropped socket aborts every
 *   stream it owned, so nothing is left running.
 */

import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { Agent, request as httpsRequest } from 'node:https'
import { connect as tlsConnect } from 'node:tls'
import { randomBytes } from 'node:crypto'
import { pathToFileURL } from 'node:url'

import WebSocket from 'ws'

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
const stateModule = await loadBridge('/src/state.js')
const bridge = await loadBridge('/index.js')

const { Context } = await load('/@deepseek-ai/cordis/lib/index.js')
const WebServer = (await load('/@deepseek-ai/dsh-host-webserver/lib/index.js')).default

const home = await mkdtemp(join(tmpdir(), 'lan-bridge-mux-'))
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

const logs = []
const state = bridge.createBridgeState({
  paths: stateModule.statePaths(home),
  log: message => { logs.push(message) },
})
await bridge.loadBridgeState(state)

// ---- stub streaming gateway ----
// Each open records the endpoint and the signal the bridge handed over, so the
// test can observe cancellation from the Host side instead of guessing.
const opened = []
const plans = new Map()

function planFor(endpoint) {
  const plan = plans.get(endpoint)
  if (plan !== undefined) return plan
  return { mode: 'items', items: [] }
}

const gateway = {
  async stream({ namespace, method, args, signal }) {
    const endpoint = namespace + '/' + method
    const plan = planFor(endpoint)
    const record = {
      endpoint, args, signal,
      aborted: false, returned: 0, nextCalls: 0,
    }
    opened.push(record)
    signal.addEventListener('abort', () => { record.aborted = true }, { once: true })
    if (plan.mode === 'reject') throw new Error('upstream exploded')
    let index = 0
    const iterator = {
      async next() {
        record.nextCalls += 1
        if (plan.mode === 'hang') {
          await new Promise(resolve => {
            if (signal.aborted) { resolve(); return }
            signal.addEventListener('abort', resolve, { once: true })
          })
          return { done: true, value: undefined }
        }
        if (index >= plan.items.length) return { done: true, value: undefined }
        const value = plan.items[index]
        index += 1
        return { done: false, value }
      },
      async return() {
        record.returned += 1
        return { done: true, value: undefined }
      },
    }
    return { [Symbol.asyncIterator]: () => iterator }
  },
}

const disposers = bridge.mountBridgeRoutes(server, state, { pairingEnabled: true, gateway })
check(disposers.length === 5, '五条桥接路由已注册（4 条 HTTP + 1 条 WS 升级）')

const ca = await readFile(join(tlsDir, 'cert.pem'))
const agent = new Agent({ ca })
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

// ---- pairing + ticket (the same door the unary route uses) ----
const device = identity.generateDeviceKeyPair()
const paired = await postTls(bridge.PAIR_PATH, { deviceId: 'phone-mux', pubKey: device.publicKeyText, name: 'MUX' })
check(paired.status === 200 && paired.json.ok === true, '配对成功')

const challenge = await postTls(bridge.AUTH_PATH, { deviceId: 'phone-mux' })
const authed = await postTls(bridge.AUTH_PATH, {
  deviceId: 'phone-mux',
  nonce: challenge.json.nonce,
  signature: identity.signNonce(challenge.json.nonce, device.privateKey),
})
check(authed.status === 200 && typeof authed.json.ticket === 'string', '签名换到 ticket')

const authHeaders = { 'x-bridge-ticket': authed.json.ticket, 'x-bridge-device': 'phone-mux' }

// ---- helpers over the mux socket ----
function openMux(headers = authHeaders) {
  const socket = new WebSocket('wss://127.0.0.1:' + String(port) + bridge.MUX_PATH, {
    ca,
    rejectUnauthorized: true,
    headers,
  })
  const frames = []
  const waiters = []
  socket.on('message', data => {
    let frame
    try { frame = JSON.parse(Buffer.from(data).toString('utf8')) } catch { frame = undefined }
    frames.push(frame)
    for (const waiter of [...waiters]) {
      if (waiter.match(frame)) {
        waiters.splice(waiters.indexOf(waiter), 1)
        waiter.resolve(frame)
      }
    }
  })
  const openedPromise = new Promise((resolve, reject) => {
    socket.once('open', resolve)
    socket.once('error', reject)
  })
  function waitForFrame(match, timeoutMs = 2000) {
    const seen = frames.find(match)
    if (seen !== undefined) return Promise.resolve(seen)
    return new Promise((resolve, reject) => {
      const waiter = { match, resolve }
      waiters.push(waiter)
      setTimeout(() => {
        const at = waiters.indexOf(waiter)
        if (at !== -1) waiters.splice(at, 1)
        reject(new Error('frame timeout'))
      }, timeoutMs).unref()
    })
  }
  const send = frame => socket.send(JSON.stringify(frame))
  return { socket, frames, openedPromise, waitForFrame, send }
}

function rawUpgrade(headers = {}) {
  return new Promise((resolve, reject) => {
    const socket = tlsConnect({ host: '127.0.0.1', port, ca, rejectUnauthorized: true }, () => {
      socket.write([
        'GET ' + bridge.MUX_PATH + ' HTTP/1.1',
        'Host: 127.0.0.1:' + String(port),
        'Upgrade: websocket',
        'Connection: Upgrade',
        'Sec-WebSocket-Key: ' + randomBytes(16).toString('base64'),
        'Sec-WebSocket-Version: 13',
        ...Object.entries(headers).map(([name, value]) => name + ': ' + value),
        '', '',
      ].join('\r\n'))
    })
    let text = ''
    socket.on('data', chunk => {
      text += chunk.toString('utf8')
      if (text.includes('\r\n')) {
        socket.destroy()
        resolve(text.split('\r\n')[0])
      }
    })
    socket.on('error', reject)
    socket.on('close', () => { resolve(text.split('\r\n')[0] ?? '') })
  })
}

// ---- 1. a whitelisted stream over a ticket-bearing handshake ----
plans.set('session/messages', { mode: 'items', items: [{ n: 1 }, { n: 2 }, { n: 3 }] })
const first = openMux()
await first.openedPromise
check(first.socket.readyState === WebSocket.OPEN, '带 ticket 的 wss 握手升到 101')
first.send({ type: 'open', streamId: 's1', endpoint: 'session/messages', payload: { args: { request: { id: 'x' } } } })
const end1 = await first.waitForFrame(frame => frame !== undefined && frame.type === 'end' && frame.streamId === 's1')
const items1 = first.frames.filter(frame => frame.type === 'item' && frame.streamId === 's1')
check(items1.length === 3, '白名单流收到 3 个 item 帧')
check(items1.map(frame => frame.value.n).join(',') === '1,2,3', 'item 值原样透传（1,2,3）')
check(end1.reason === 'completed', '3 个 item 之后收到 end 帧（reason=completed）')
check(opened.length === 1 && opened[0].endpoint === 'session/messages', '网关收到一次 session/messages 流式调用')
check(opened[0].args.request.id === 'x', 'payload.args 原样交给网关')

// ---- 1b. two streams on one socket interleave without losing order ----
// One connection multiplexes; each stream's frames must stay in its own pump's order.
plans.set('session/list', { mode: 'items', items: [{ k: 'a' }, { k: 'b' }] })
plans.set('fs/readFile', { mode: 'items', items: [{ k: 'c' }, { k: 'd' }, { k: 'e' }] })
first.send({ type: 'open', streamId: 'm1', endpoint: 'session/list', payload: { args: {} } })
first.send({ type: 'open', streamId: 'm2', endpoint: 'fs/readFile', payload: { args: {} } })
await first.waitForFrame(frame => frame.streamId === 'm1' && frame.type === 'end')
await first.waitForFrame(frame => frame.streamId === 'm2' && frame.type === 'end')
const m1Values = first.frames.filter(frame => frame.streamId === 'm1' && frame.type === 'item').map(frame => frame.value.k)
const m2Values = first.frames.filter(frame => frame.streamId === 'm2' && frame.type === 'item').map(frame => frame.value.k)
check(m1Values.join(',') === 'a,b', '同一连接上 m1 的 2 个 item 保持顺序（a,b）')
check(m2Values.join(',') === 'c,d,e', '同一连接上 m2 的 3 个 item 保持顺序（c,d,e）')

// ---- 1c. a whitelisted endpoint whose gateway rejects before any item ----
// Nothing was opened, so the only honest frame is open-failed, not a silent end.
plans.set('session/rename', { mode: 'reject' })
first.send({ type: 'open', streamId: 'r1', endpoint: 'session/rename', payload: { args: {} } })
const rejectFailed = await first.waitForFrame(frame => frame.streamId === 'r1' && (frame.type === 'open-failed' || frame.type === 'item'))
check(rejectFailed.type === 'open-failed', '网关在开流前就报错时回 open-failed（不是 item/end）')
check(rejectFailed.error.code === 'upstream-error', 'open-failed 带上游错误码（code=upstream-error）')
check(first.frames.filter(frame => frame.streamId === 'r1' && frame.type === 'item').length === 0, '失败的开流零 item 帧')

// ---- 2. a non-whitelisted endpoint never reaches the gateway ----
plans.set('shell/run', { mode: 'items', items: [{ trick: true }] })
first.send({ type: 'open', streamId: 's2', endpoint: 'shell/run', payload: { args: { command: 'whoami' } } })
const failed = await first.waitForFrame(frame => frame.streamId === 's2' && frame.type === 'open-failed')
check(failed.error.code === 'forbidden', 'shell/run 回 open-failed（code=forbidden）')
check(opened.filter(record => record.endpoint === 'shell/run').length === 0, 'shell/run 在网关侧零调用')
check(logs.some(line => line.includes('refused shell/run')), '拒绝写入桥接日志')

// ---- 3. no ticket: refused before any upgrade ----
const noTicket = await rawUpgrade({ 'x-bridge-device': 'phone-mux' })
check(noTicket.startsWith('HTTP/1.1 401'), '无 ticket 的 mux 握手返回 401（未升级）：' + noTicket)
const badTicket = await rawUpgrade({ 'x-bridge-device': 'phone-mux', 'x-bridge-ticket': 'v1.deadbeef' })
check(badTicket.startsWith('HTTP/1.1 401'), '伪造 ticket 的 mux 握手返回 401：' + badTicket)

// ---- 4. cancel ends exactly that upstream stream ----
plans.set('session/prompt', { mode: 'hang' })
first.send({ type: 'open', streamId: 's3', endpoint: 'session/prompt', payload: { args: {} } })
await new Promise(resolve => setTimeout(resolve, 50))
const hanging = opened.find(record => record.endpoint === 'session/prompt')
check(hanging !== undefined, 'cancel 场景的流已开到网关')
check(hanging.nextCalls === 1, 'cancel 前网关的 first next() 正在挂起（nextCalls=1）')
first.send({ type: 'cancel', streamId: 's3' })
await new Promise(resolve => setTimeout(resolve, 100))
check(hanging.aborted === true, 'cancel 帧让该流的 AbortSignal 进入 aborted')
check(hanging.returned >= 1, 'cancel 帧让网关迭代器被 return（returned=' + String(hanging.returned) + '）')

// the socket and the other stream are untouched by one cancel
const stillFirst = opened.find(record => record.endpoint === 'session/messages')
check(stillFirst !== undefined && stillFirst.aborted === false, 'cancel 只终止目标流，别的流不受影响')

// ---- 5. dropping the socket aborts every stream it owns ----
plans.set('session/fork', { mode: 'hang' })
plans.set('session/create', { mode: 'hang' })
const second = openMux()
await second.openedPromise
second.send({ type: 'open', streamId: 'd1', endpoint: 'session/fork', payload: { args: {} } })
second.send({ type: 'open', streamId: 'd2', endpoint: 'session/create', payload: { args: {} } })
await new Promise(resolve => setTimeout(resolve, 50))
const beforeDrop = opened.filter(record => record.endpoint === 'session/fork' || record.endpoint === 'session/create')
check(beforeDrop.length === 2, '两个挂起流都已开到网关')
second.socket.terminate()
await new Promise(resolve => setTimeout(resolve, 150))
check(beforeDrop.every(record => record.aborted === true), '断连后两条流的 AbortSignal 都被触发')
check(beforeDrop.every(record => record.returned >= 1), '断连后两条流的迭代器都被 return')
check(beforeDrop.every(record => record.nextCalls === 1), '断连后没有多余的 next()（不会空转）')

// ---- 6. disposal removes the upgrade route and closes accepted sockets ----
first.socket.close()
await new Promise(resolve => setTimeout(resolve, 50))
for (const dispose of disposers) dispose()
const afterDispose = await rawUpgrade({ ...authHeaders })
check(afterDispose.length === 0 || afterDispose.includes('404') || afterDispose.startsWith('HTTP/1.1 400'),
  'dispose 后 mux 升级路由不再接受（' + (afterDispose.length === 0 ? '连接被销毁' : afterDispose) + '）')

await ctx.fiber.dispose()
await rm(home, { recursive: true, force: true })
console.log(failures === 0 ? 'PASS' : 'FAIL ' + String(failures))
if (failures !== 0) process.exitCode = 1
