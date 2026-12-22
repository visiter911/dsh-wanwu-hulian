// src/p2p/session.js — 电脑端 P2P 会话：UDP + STUN + 打洞 + 握手 + 加密 + 可靠层。
import dgram from 'node:dgram'
import os from 'node:os'
import { stunQuery } from './stun.js'
import { createHandshake, HS_PREFIX } from './handshake.js'
import { sealFrame, openFrame } from './crypto.js'
import { ReliableChannel } from './reliable.js'
import { P2pApp } from './transport.js'

/// 打洞探针文本（纯 UDP 明文，握手前后都可发；不是 §8 帧）。
export const KNOCK = 'knock'

/// 解析 64 位 hex 形式的 PSK（trim 后校验），返回 32 字节 Buffer。
/// @throws {Error} 长度不对或含非十六进制字符
export function ParsePskHex(raw) {
  if (Buffer.isBuffer(raw)) {
    if (raw.length !== 32) throw new Error('p2p: PSK 必须是 32 字节')
    return raw
  }
  const hex = String(raw ?? '').trim()
  if (hex.length !== 64) throw new Error('p2p: PSK 必须是 64 个十六进制字符（32 字节），收到 ' + hex.length)
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) throw new Error('p2p: PSK 含有非十六进制字符')
  return Buffer.from(hex, 'hex')
}

/// 一个候选：{ ip, port, type: 'host'|'srflx' }。

export class P2pSession {
  constructor({ peerId = 'wanwu-pc', brokerUrl, stunServer, psk, bindPort = 0, policy, getGateway, log = () => {} } = {}) {
    this.peerId = peerId
    this.brokerUrl = brokerUrl
    this.stunServer = stunServer
    this.psk = psk
    this.bindPort = bindPort
    this.policy = policy
    this.getGateway = getGateway
    this.log = log
    this.candidates = []
    this.peerAddr = null
    this.hs = null
    this.reliable = null
    this.app = null
    this.sendSeq = 0n
    this.inState = { recvSeq: -1n, replayStrikes: 0 }
    this.closed = false
  }

  get handshakeReady() { return this.hs !== null && this.hs.state.done }

  async open() {
    // PSK 必须与手机端同一口径：**64 个十六进制字符 = 32 字节**（手机端 p2p_connect.dart
    // 的 _pskBytes 是 hex 解码）。按 UTF-8 编字符串会让双方 auth_key 不同 → 必然 AUTH_FAILED。
    this.pskBytes = ParsePskHex(this.psk)
    this.sock = dgram.createSocket('udp4')
    await new Promise((resolve, reject) => {
      this.sock.once('error', reject)
      this.sock.bind(this.bindPort, '0.0.0.0', () => resolve())
    })
    const addr = this.sock.address()
    const ifaces = Object.values(os.networkInterfaces()).flat().filter(x => x && x.family === 'IPv4' && !x.internal)
    for (const i of ifaces) this.candidates.push({ ip: i.address, port: addr.port, type: 'host' })
    if (this.candidates.length === 0) this.candidates.push({ ip: '127.0.0.1', port: addr.port, type: 'host' })
    if (this.stunServer !== undefined && this.stunServer !== null) {
      try {
        const srflx = await stunQuery(this.stunServer.host, this.stunServer.port, 1500, this.sock)
        this.candidates.push({ ip: srflx.ip, port: srflx.port, type: 'srflx' })
      } catch (error) {
        this.log('p2p: STUN 失败 ' + error.message)
      }
    }
    this.sock.on('message', (msg, rinfo) => this.onDatagram(msg, rinfo))
    this.log('p2p: 本端 ' + addr.address + ':' + addr.port + ' 候选=' + JSON.stringify(this.candidates))
    return { address: addr.address, port: addr.port }
  }

  onDatagram(msg, rinfo) {
    if (this.closed || msg.length === 0) return

    // ---- peer-reflexive 来源校正（与 spike 的 g1 逻辑一致）----
    // 任何入站包都证明「对端在这个地址可达」，比从 broker 候选里猜第一个可靠得多
    // （多网卡 / 链路本地 / 端口不一致都会猜错）。对端既然能发到我们，我们一定能发回去。
    const endpoint = rinfo.address + ':' + rinfo.port
    const prev = this.peerAddr
    const moved = prev === null || prev.ip !== rinfo.address || prev.port !== rinfo.port
    if (moved) {
      this.peerAddr = { ip: rinfo.address, port: rinfo.port, type: 'prflx' }
      this.log('p2p: 对端来源更新为 ' + endpoint)
    }

    const text = msg.toString('utf8')
    // knock 是打洞探针（不是 §8 帧）：对端以「收到任意回包」为打通信号，所以必须回一个。
    //
    // 但**只在新来源（moved）时回**：两端都无条件回敲会形成 knock 互相回弹，
    // 真机实测扩散到 14,000+ 条 `回敲`，把事件循环淹没、握手永远跑不完。
    // 同源重复 knock 只更新状态、不再回包（每个 endpoint 只回一次）。
    if (text.startsWith(KNOCK)) {
      if (moved) {
        this.sock.send(Buffer.from(KNOCK, 'utf8'), rinfo.port, rinfo.address)
        this.log('p2p: 回敲 ' + endpoint)
      }
    }

    // 握手还没开始 / 还没收到对端 hello 时，地址一变立刻补发 hello
    // （否则 hello 可能发去了刚被淘汰的候选地址，对端永远收不到）。
    if (moved && this.hs !== null && !this.hs.state.done && this.hs.state.peerChallenge === null) {
      this.hs.resendHello()
      this.log('p2p: 补发 hello -> ' + endpoint)
    }

    if (msg.length >= HS_PREFIX.length && msg.subarray(0, HS_PREFIX.length).toString('utf8') === HS_PREFIX) {
      let obj
      try { obj = JSON.parse(msg.subarray(HS_PREFIX.length).toString('utf8')) } catch { return }
      this.hs?.onMessage(obj)
      return
    }
    if (text.startsWith(KNOCK)) return  // knock 已回，不参与数据路径
    if (!this.handshakeReady) return
    const r = openFrame(this.hs.keys().kPhone2Pc, this.hs.keys().noncePrefix, 'p2c', msg, this.inState)
    if (!r.ok) {
      this.log('p2p: 丢帧 ' + r.error + (r.seq !== undefined ? ' seq=' + r.seq : ''))
      if (r.error === 'REPLAY_ATTACK') this.close()
      return
    }
    this.reliable.onFrame(r.plaintext.toString('utf8'))
  }

  /// 对端候选全部打洞（裸 UDP knock），随后启动握手。
  async punch(remoteCandidates) {
    const usable = (remoteCandidates ?? []).filter(c => c && c.type !== 'relay' && !c.ip.startsWith('169.254.') && c.ip !== '0.0.0.0')
    for (const c of usable) {
      for (let i = 0; i < 3; i += 1) {
        this.sock.send(Buffer.from('knock'), c.port, c.ip)
        await new Promise(r => setTimeout(r, 80))
      }
    }
    this.peerAddr = usable.find(c => c.type === 'srflx') ?? usable[0] ?? null
    return this.peerAddr
  }

  sendHandshakeObj(obj) {
    if (this.peerAddr === null) return
    const bytes = Buffer.from(HS_PREFIX + JSON.stringify(obj), 'utf8')
    this.sock.send(bytes, this.peerAddr.port, this.peerAddr.ip)
  }

  startHandshake() {
    this.hs = createHandshake({
      role: 'pc',
      psk: this.pskBytes,
      send: obj => this.sendHandshakeObj(obj),
      log: this.log,
      onReady: st => {
        this.log('p2p: 握手完成 sid=' + st.sid.toString('hex').slice(0, 8))
        this.reliable = new ReliableChannel({
          send: plain => this.sendPlain(plain),
          onMessage: text => this.app?.onMessage(text),
        })
        this.app = new P2pApp({
          send: text => this.reliable.sendText(text),
          gateway: this.getGateway?.(),
          policy: this.policy,
          log: this.log,
        })
      },
      onFail: code => { this.log('p2p: 握手失败 ' + code); this.close() },
    })
    this.hs.start()
  }

  sendPlain(plain) {
    if (this.peerAddr === null || !this.handshakeReady) return
    this.sendSeq += 1n
    // 方向口径与手机端 handshake.dart 对齐：phone 是 sendDir='p2c' / recvDir='c2p'，
    // 所以 PC 端**发**必须用 'c2p'（手机按 recvDir 解）、**收**必须用 'p2c'。
    // 旧的 'p2c'/ 'c2p' 写反了，真机跨端必然 AUTH_TAG。
    const frame = sealFrame(this.hs.keys().kPc2Phone, this.hs.keys().noncePrefix, 'c2p', this.sendSeq, Buffer.from(plain, 'utf8'))
    this.sock.send(frame, this.peerAddr.port, this.peerAddr.ip)
  }

  close() {
    if (this.closed) return
    this.closed = true
    try { this.reliable?.close() } catch {}
    try { this.app?.close() } catch {}
    try { this.sock?.close() } catch {}
  }
}
