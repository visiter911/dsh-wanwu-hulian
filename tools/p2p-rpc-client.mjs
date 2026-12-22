// tools/p2p-rpc-client.mjs — PC 侧测试客户端：经由 stand-in 的 broker + 真 UDP 打洞，
// 用与手机 P2pConnector 相同的线上协议发起一次 RPC（验证 gateway/RPC 面）。
//
// 用法：node tools/p2p-rpc-client.mjs --broker http://127.0.0.1:18899 \
//          --pc wanwu-pc --self p2p-rpc-client --endpoint session/list [--psk <64hex>]

import dgram from 'node:dgram'
import http from 'node:http'
import { randomBytes } from 'node:crypto'

import { createHandshake } from '../src/p2p/handshake.js'
import { ReliableChannel } from '../src/p2p/reliable.js'
import { sealFrame, openFrame } from '../src/p2p/crypto.js'
import { effectivePolicy } from '../src/policy.js'

const arg = (n, d) => {
  const i = process.argv.indexOf('--' + n)
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : d
}
const brokerUrl = arg('broker', 'http://127.0.0.1:18899')
const pcId = arg('pc', 'wanwu-pc')
const selfId = arg('self', 'p2p-rpc-client')
const endpoint = arg('endpoint', 'session/list')
const pskHex = arg('psk', '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff')

const post = (path, body) => new Promise((resolve, reject) => {
  const u = new URL(brokerUrl + path)
  const data = Buffer.from(JSON.stringify(body), 'utf8')
  const req = http.request({ host: u.hostname, port: u.port, path: u.pathname, method: 'POST', headers: { 'content-type': 'application/json', 'content-length': data.length } }, res => {
    let t = ''
    res.on('data', c => { t += c })
    res.on('end', () => { try { resolve(JSON.parse(t)) } catch (e) { reject(e) } })
  })
  req.on('error', reject)
  req.end(data)
})
const get = path => new Promise((resolve, reject) => {
  const u = new URL(brokerUrl + path)
  const req = http.request({ host: u.hostname, port: u.port, path: u.pathname, method: 'GET' }, res => {
    let t = ''
    res.on('data', c => { t += c })
    res.on('end', () => { try { resolve({ status: res.statusCode, body: JSON.parse(t) }) } catch (e) { reject(e) } })
  })
  req.on('error', reject)
  req.end()
})

const psk = Buffer.from(pskHex, 'hex')
const sock = dgram.createSocket('udp4')
await new Promise(r => sock.bind(0, '0.0.0.0', r))
const myPort = sock.address().port
console.log('[client] udp ' + myPort)

let peerAddr = null
let upstream = false
let reliable = null
let hs = null
let sendSeq = 0n
let resolvePunch = null
const punched = new Promise(r => { resolvePunch = r })
const waiters = new Map()
let nextId = 1
let resolveReady = () => {}
const ready = new Promise(r => { resolveReady = r })
const inState = { recvSeq: -1n, replayStrikes: 0 }

const sendReliable = text => {
  sendSeq += 1n
  const frame = sealFrame(hs.keys().kPhone2Pc, hs.keys().noncePrefix, 'p2c', sendSeq, Buffer.from(text, 'utf8'), 0)
  sock.send(frame, peerAddr.port, peerAddr.ip)
}
reliable = new ReliableChannel({
  send: sendReliable,
  onMessage: text => {
    let msg = null
    try { msg = JSON.parse(text) } catch { return }
    if (msg && msg.t === 'res') {
      const w = waiters.get(msg.id)
      if (w) { waiters.delete(msg.id); w(msg) }
    }
  },
  log: m => console.log('[client] reliable ' + m),
})

sock.on('message', (msg, rinfo) => {
  const text = msg.toString('utf8')
  if (text.startsWith('HS1:')) {
    console.log('[client] <- HS1 ' + text.slice(4, 220))
    if (hs !== null) hs.onMessage(JSON.parse(text.slice(4)))
    return
  }
  if (text.startsWith('knock')) {
    const good = rinfo.address.startsWith('192.168.')
    if (good || peerAddr === null) peerAddr = { ip: rinfo.address, port: rinfo.port }
    if (good) resolvePunch(rinfo)
    sock.send(Buffer.from('knock'), rinfo.port, rinfo.address)
    return
  }
  if (msg.length >= 8 + 16 && msg[0] === 0x01) {
    if (hs === null || hs.state.done !== true) return
    const dec = openFrame(hs.keys().kPc2Phone, hs.keys().noncePrefix, 'c2p', msg, inState)
    if (dec.ok) reliable.onFrame(dec.plaintext.toString('utf8'))
    return
  }

})

await post('/signal/register', { t: 'register', eid: selfId, role: 'pc', ttl: 120 })
await post('/signal/send', { t: 'candidates', from: selfId, to: pcId, sid: '', ice: [{ ip: '127.0.0.1', port: myPort, type: 'host' }] })

let p = { status: 404, body: null }
for (let i = 0; i < 20 && p.status === 404; i++) {
  await new Promise(r => setTimeout(r, 250))
  p = await get('/peer/' + encodeURIComponent(pcId))
}
if (p.status === 404) { console.log('[client] pc not registered'); process.exit(2) }
console.log('[client] pc candidates = ' + JSON.stringify(p.body.candidates))
const usable = p.body.candidates.filter(c => !c.ip.startsWith('169.254.') && c.type !== 'relay')
for (const c of usable) sock.send(Buffer.from('knock'), c.port, c.ip)
console.log('[client] punched to ' + JSON.stringify(usable))

sock.send(Buffer.from('knock'), usable[0].port, usable[0].ip)
await Promise.race([punched, new Promise((_, rej) => setTimeout(() => rej(new Error('knock timeout')), 8000))])
console.log('[client] peer = ' + JSON.stringify(peerAddr))

// 对拍客户端模拟**真实手机**：role='phone'，被动等 PC 发 hello，然后回 auth。
// 数据方向：手机发 p2c、收 c2p（与 dsh-flutter 的 P2pConnector 一致）。
hs = createHandshake({
  role: 'phone',
  psk,
  send: obj => sock.send(Buffer.from('HS1:' + JSON.stringify(obj)), peerAddr.port, peerAddr.ip),
  onReady: () => { console.log('[client] handshake ready'); resolveReady() },
  onFail: code => { console.log('[client] handshake fail ' + code); process.exit(4) },
  log: m => console.log('[client] hs ' + m),
})
// 客户端（role=phone）：不主动发 hello，等 PC 发来；createHandshake 对 phone 的 start() 是空操作。
hs.start()
await Promise.race([ready, new Promise((_, rej) => setTimeout(() => rej(new Error('handshake timeout')), 15000))])

const sessionList = await new Promise((resolve, reject) => {
  const id = nextId
  nextId += 1
  waiters.set(id, resolve)
  reliable.sendText(JSON.stringify({ t: 'req', id, endpoint, args: {} }))
  setTimeout(() => reject(new Error('rpc timeout')), 5000)
})

// 策略面：同样跑一次被硬拒的端点，确认拒绝路径。
const denied = await new Promise((resolve, reject) => {
  const id = nextId
  nextId += 1
  waiters.set(id, resolve)
  reliable.sendText(JSON.stringify({ t: 'req', id, endpoint: 'plugin/slots', args: {} }))
  setTimeout(() => reject(new Error('rpc timeout')), 5000)
})

console.log('RESULT ' + JSON.stringify({ ok: sessionList, denied }))
sock.close()
process.exit(0)
