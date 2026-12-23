// tools/stand-in-p2p-desktop.mjs — 手机真实 App ↔ 万物互联 PC 插件 P2P 全链路联调用。
//
// 一个进程里同时起三件东西：
//   1. 本地 rendezvous broker（/signal/register、/signal/send、/signal/poll 信箱协议，
//      与手机 dsh/p2p/signaling.dart 的字段一致）；
//   2. P2pSession（真实 UDP 打洞 + §7 握手 + §8 加密帧，PSK 与手机一致）；
//   3. 一个最小的 gateway：实现 session/list 与 models/catalog，供手机 DshClient 发 RPC。
//
// 用法：node tools/stand-in-p2p-desktop.mjs [--port 18899] [--host 0.0.0.0] [--psk <64hex>]
//        [--pc <id>] [--phone <id>] [--stun off]
//
// 手机侧：设置 → 电脑连接 → P2P 直连（实验）填：
//   Rendezvous 地址 = http://<本机局域网 IP>:<port>
//   STUN 服务器     = 留空（同网段只用 host 候选）
//   本机 peer id    = 上面 --phone 的值
//   电脑 peer id    = 上面 --pc 的值
//   预共享密钥      = 上面 --psk 的值
//
// 只用 Node 内置模块，不引入任何 npm 依赖。

import dgram from 'node:dgram'
import http from 'node:http'
import { randomBytes } from 'node:crypto'

import { P2pSession } from '../src/p2p/session.js'
import { waitPeerCandidates } from '../src/p2p/wait-peer.js'
import { effectivePolicy } from '../src/policy.js'

const arg = (name, fallback) => {
  const hit = process.argv.indexOf('--' + name)
  return hit >= 0 && hit + 1 < process.argv.length ? process.argv[hit + 1] : fallback
}

// PC 自己的候选（真实 host 会把候选发到 broker；这里保持空即可由 host 侧注册）
let pcCandidatesRef = []
const port = Number(arg('port', '18899'))
const host = arg('host', '0.0.0.0')
const psk = arg('psk', '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff')
const pcId = arg('pc', 'wanwu-pc')
const phoneId = arg('phone', 'harmony-tablet')
const stunOff = arg('stun', 'off')

// ---- 仅测试用：--phone-lan-ip ----
//
// 手机端 P2pConnector 报的候选只有 127.0.0.1 / 10.0.2.2（模拟器口径），没有本机局域网 IP；
// 当手机与 PC 同网段、但 Windows 防火墙挡入站 UDP 时，可以让 PC 先向手机的局域网地址
// 发 knock（出站 UDP 通常放行，防火墙状态表随后允许回包）。
// **默认不启用，也不把任何 LAN IP 写进源码**：只有命令行了 --phone-lan-ip 才生效。
const phoneLanIp = arg('phone-lan-ip', '')
const lanIpValid = /^[0-9]{1,3}(\.(?:[0-9]{1,3})){3}$/.test(phoneLanIp)
const log = m => console.log('[' + new Date().toISOString().slice(11, 19) + '] ' + m)

// ---------------- 1. 本地 rendezvous broker（信箱式） ----------------
//
// 每封信是一读即焚的条目：{ t, from, to, sid, ice }。手机 register 用 eid+role，
// 然后用 send 把自己的候选投给对端，用 poll 取自己的信箱。
const mailboxes = new Map() // eid -> [item]

const registeredPeers = new Map() // peerId -> { peerId, candidates, token }
const push = (eid, item) => {
  const box = mailboxes.get(eid) ?? []
  box.push(item)
  mailboxes.set(eid, box)
  log('broker: ' + eid + ' <- ' + item.t + '（积压 ' + box.length + '）')
}

const readJson = req => new Promise((resolve, reject) => {
  let text = ''
  req.on('data', c => { text += c })
  req.on('end', () => {
    if (text === '') return resolve({})
    try { resolve(JSON.parse(text)) } catch (error) { reject(error) }
  })
  req.on('error', reject)
})

const replyJson = (res, code, body) => {
  const text = JSON.stringify(body)
  res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(text) })
  res.end(text)
}

const broker = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x')
    if (req.method === 'POST' && url.pathname === '/signal/register') {
      const body = await readJson(req)
      log('broker: register eid=' + String(body.eid) + ' role=' + String(body.role))
      return replyJson(res, 200, { ok: true })
    }
    if (req.method === 'POST' && url.pathname === '/signal/send') {
      const body = await readJson(req)
      push(String(body.to), { t: 'candidates', from: body.from, sid: body.sid ?? '', ice: body.ice ?? [] })
      if (Array.isArray(body.ice) && body.ice.length > 0) {
        registeredPeers.set(String(body.from), { peerId: String(body.from), candidates: body.ice, token: '' })
        log('broker: 记录 ' + String(body.from) + ' 候选=' + JSON.stringify(body.ice))
      }
      // 手机把候选投给了我们（to=pcId）；这里把**我方候选**回投到它自己的信箱，
      // 否则手机 poll 永远拿不到对端候选 -> ICE_TIMEOUT（真机实测就卡在这）。
      if (body.to === pcId && Array.isArray(pcCandidatesRef) && pcCandidatesRef.length > 0) {
        push(String(body.from), { t: 'candidates', from: pcId, sid: '', ice: pcCandidatesRef })
        log('broker: 回投 wnwu-pc 候选到 ' + String(body.from))
      }
      return replyJson(res, 200, { ok: true })
    }
    if (req.method === 'POST' && url.pathname === '/signal/poll') {
      const body = await readJson(req)
      const eid = String(body.eid)
      const items = mailboxes.get(eid) ?? []
      mailboxes.set(eid, [])
      return replyJson(res, 200, { items })
    }
    // ---- PC 侧（src/p2p/signaling.js）的扁平路由：/register 与 /peer/:id ----
    //
    // 手机端与 PC 端用的是两套不同的信令路径，所以 broker 两套都提供：
    // 手机 POST /signal/register|send|poll（信箱），PC POST /register + GET /peer/:id。
    // 两种写法都落到同一张 peer 表。
    if (req.method === 'POST' && url.pathname === '/register') {
      const body = await readJson(req)
      const id = String(body.peerId)
      registeredPeers.set(id, { peerId: id, candidates: Array.isArray(body.candidates) ? body.candidates : [], token: body.token ?? '' })
      // 真实 DSH host 走 /register：把它的候选记成「PC 侧候选」用于回投手机。
      if (id !== phoneId && Array.isArray(body.candidates) && body.candidates.length > 0) {
        pcCandidatesRef = body.candidates
      }
      log('broker: register(flat) ' + id + ' 候选=' + JSON.stringify(registeredPeers.get(id).candidates))
      return replyJson(res, 200, { ok: true })
    }
    if (req.method === 'GET' && url.pathname.startsWith('/peer/')) {
      const id = decodeURIComponent(url.pathname.slice('/peer/'.length))
      const row = registeredPeers.get(id)
      if (row === undefined) return replyJson(res, 404, { error: 'peer not registered', peerId: id })
      return replyJson(res, 200, row)
    }
    if (req.method === 'GET' && url.pathname === '/healthz') {
      return replyJson(res, 200, { ok: true, mailboxes: [...mailboxes.keys()] })
    }
    return replyJson(res, 404, { error: 'not found', path: url.pathname })
  } catch (error) {
    replyJson(res, 500, { error: String(error && error.message ? error.message : error) })
  }
})

await new Promise((resolve, reject) => {
  broker.once('error', reject)
  broker.listen(port, host, resolve)
})
const brokerUrl = 'http://127.0.0.1:' + String(port)
log('broker 监听 http://' + host + ':' + String(port) + '（手机填 http://<本机局域网 IP>:' + String(port) + '）')

// ---------------- 2. 最小 gateway ----------------
//
// 只实现两个可验证端点；其余端点返回明确的 bridge-down，便于手机侧看到真实错误而不是超时。
const sessions = [
  { sessionId: 'standin-session-1', title: '万物互联联调会话', workingDirectory: '/tmp/wanwu-standin', updatedAt: Date.now() },
]

const gateway = {
  async invoke({ namespace, method, args }) {
    log('gateway: ' + namespace + '/' + method + ' args=' + JSON.stringify(args ?? {}))
    if (namespace === 'session' && method === 'list') {
      return { sessions, total: sessions.length }
    }
    if (namespace === 'models' && method === 'catalog') {
      return {
        providers: [
          { id: 'standin', name: 'Stand-in', models: [{ id: 'standin-model', name: 'stand-in-model' }], selected: 'standin-model' },
        ],
      }
    }
    const error = new Error('endpoint not implemented by stand-in: ' + namespace + '/' + method)
    error.code = 'bridge-down'
    throw error
  },
  async stream() {
    throw Object.assign(new Error('stream endpoints not implemented by stand-in'), { code: 'bridge-down' })
  },
}

// ---------------- broker-only 模式 ----------------
//
// --broker-only：只提供 rendezvous（不起 P2pSession），用于让**真实 DSH host** 的
// 插件接同一个 broker —— 否则 stand-in 自己的 P2pSession 会和真实 host 抢同一个 peer id。
if (arg('broker-only', '') === '1' || arg('broker-only', '') === 'true') {
  pcCandidatesRef = []   // broker-only 下没有本端候选可回投
  log('=== broker-only 就绪（不启动 P2pSession）===')
  log('  broker : http://<本机局域网 IP>:' + String(port))
  const keep = setInterval(() => {}, 1 << 30)
  process.on('SIGINT', () => { clearInterval(keep); broker.close(); process.exit(0) })
  await new Promise(() => {})
}

// ---------------- 3. P2pSession ----------------
const session = new P2pSession({
  peerId: pcId,
  brokerUrl,
  stunServer: stunOff === 'off' ? null : undefined,
  psk,
  bindPort: 0,
  policy: effectivePolicy(undefined),
  getGateway: () => gateway,
  log,
})

await session.open()
await (await import('../src/p2p/signaling.js')).registerPeer(brokerUrl, {
  peerId: pcId,
  candidates: session.candidates,
})
pcCandidatesRef = session.candidates
log('p2p: 已向 broker 注册 ' + pcId + ' 候选=' + JSON.stringify(session.candidates))

// 不阻塞等待手机：register / peer 查询 / RPC 都由 P2pSession 与 gateway 直接处理，
// 手机的 knock/hello 一旦到达就会走到 onDatagram → 握手 → 可靠层 → P2pApp.handleReq。
// （单独起 tools/p2p-rpc-client.mjs 也能立刻验证 RPC 面。）
void waitPeerCandidates({ brokerUrl, peerId: phoneId, timeoutMs: 3_600_000, intervalMs: 2_000, log })
  .then(cands => {
    if (cands === null) return
    log('p2p: 手机已注册 ' + JSON.stringify(cands))
    if (lanIpValid) {
      // 同一 port、换成手机局域网 IP，让 PC 先发起 knock。
      const port0 = cands.find(c => c && typeof c.port === 'number')?.port
      if (typeof port0 === 'number') {
        const extra = { ip: phoneLanIp, port: port0, type: 'host' }
        log('p2p: [仅测试] 补一个 LAN 候选 ' + JSON.stringify(extra) + ' 并先发 knock')
        void session.punch([extra])
      } else {
        log('p2p: [仅测试] 候选里没有可用 port，跳过 LAN knock')
      }
    } else {
      log('p2p: 不主动打洞（等对端 knock 到达后由 onDatagram 推进）')
    }
  })
  .catch(error => log('p2p: 等手机候选失败 ' + String(error?.message ?? error)))


// ---- 方向口径已修在 src/p2p/session.js（PC 发 c2p / 收 p2c），工具层不再覆盖。----

let pinged = false
const interval = setInterval(async () => {
  if (!session.handshakeReady || pinged) return
  pinged = true
  log('p2p: 握手 ready，手机 ' + JSON.stringify(session.peerAddr))
  try {
    // 握完先打一条明文心跳，确认数据帧可解（失败只记录，不退出）。
    session.sendPlain('ping dsh')
    log('p2p: 已发加密 ping')
  } catch (error) {
    log('p2p: 发送失败 ' + String(error && error.message ? error.message : error))
  }
}, 300)


// 握手 ready 后把可靠层收到的消息转给 P2pApp（stand-in 没有 RpcHost，这里就地构造）。
// 注意：P2pSession 在 onReady 里已经建了 this.app（getGateway 提供 gateway），
// 这里只需要在每次客户端到达、可靠层换代后把 onMessage 指向 it.app。

// 一旦收到对端包（knock 打洞或 HS1 hello），PC 侧握手状态机必须已经建好，
// 否则 hello 会被 this.hs === null 直接丢掉。
//
// 谁先发 hello：手机侧（真实 App 的 P2pSession.roleName='phone'，它等对端先发，
// 自己也会在 startHandshake 里发一个）。为了避免两边互相等，PC 端在这里主动
// 建握手状态并立刻发 hello（P2pSession.startHandshake 对 role='pc' 正是这样）。
// 与真实 host 同口径：punch 后立即启动握手（phone 从不先发 hello，只会回应我们的）。
session.startHandshake()
const ensureAppWiring = setInterval(() => {
  const app = session.app
  const ch = session.reliable
  if (app === null || ch === null) return
  if (ch.__wiredToStandIn === true) return
  const prev = ch.onMessage
  ch.onMessage = text => {
    app.onMessage(text)
    if (typeof prev === 'function') prev(text)
  }
  ch.__wiredToStandIn = true
  log('p2p: 可靠层已接到 P2pApp（RPC/mux 将进入 gateway）')
}, 200)

const shutdown = async () => {
  clearInterval(interval)
  try { session.close() } catch {}
  try { broker.close() } catch {}
  process.exit(0)
}
process.on('SIGINT', async () => { clearInterval(ensureAppWiring); clearInterval(ensureHandshake); await shutdown() })
process.on('SIGTERM', async () => { clearInterval(ensureAppWiring); clearInterval(ensureHandshake); await shutdown() })

log('=== 就绪 ===')
log('  broker : http://<本机局域网 IP>:' + String(port))
log('  pc id  : ' + pcId)
log('  phone  : ' + phoneId)
log('  psk    : ' + psk)
log('  stun   : ' + (stunOff === 'off' ? 'off（同网段只用 host 候选）' : 'on'))
