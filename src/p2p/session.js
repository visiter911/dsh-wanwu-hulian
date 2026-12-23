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
    this.armedHandshake = false
    this.candidates = []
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

    // ---- armed 握手（awaitPeerThenStartHandshake）----
    // 对端真正能发包给我们了，才启动握手；否则 PC 会在手机还没进入会话时就把 hello 发出去，
    // 手机回去时窗口已错过（真机实测 HANDSHAKE_TIMEOUT）。
    const inboundIsHs = msg.length >= HS_PREFIX.length
      && msg.subarray(0, HS_PREFIX.length).toString('utf8') === HS_PREFIX
    if (this.armedHandshake && this.hs === null) {
      this.armedHandshake = false
      this.startHandshake()
      this.log('p2p: 收到对端首个入站包，启动握手（armed）')
      // 这个入站包如果是 hello（手机先发），必须在建好状态机之后交给它，不能丢。
      if (inboundIsHs) {
        let obj
        try { obj = JSON.parse(msg.subarray(HS_PREFIX.length).toString('utf8')) } catch { return }
        this.hs?.onMessage(obj)
        return
      }
    }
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

  /// 对端候选全部打洞（裸 UDP knock）。
  ///
  /// **不覆盖已从入站包学到的 prflx 地址**：手机端候选通常只有 127.0.0.1 / 10.0.2.2（模拟器
  /// 口径），而真正能到的地址是它发包时暴露的 LAN 源地址。旧实现无条件用 `usable[0]` 覆盖，
  /// 会把 hello 发去 127.0.0.1，手机永远收不到（真机 HANDSHAKE_TIMEOUT 的根因之一）。
  async punch(remoteCandidates) {
    const usable = (remoteCandidates ?? []).filter(c => c && c.type !== 'relay' && !c.ip.startsWith('169.254.') && c.ip !== '0.0.0.0')
    for (const c of usable) {
      for (let i = 0; i < 3; i += 1) {
        this.sock.send(Buffer.from('knock'), c.port, c.ip)
        await new Promise(r => setTimeout(r, 80))
      }
    }
    // 只记候选；要发 hello 时全部地址都发（见 handshakeTargets）。
    this.candidates = usable.map(c => ({ ip: c.ip, port: c.port, type: c.type ?? 'host' }))
    if (this.peerAddr === null || this.peerAddr.type !== 'prflx') {
      this.peerAddr = usable.find(c => c.type === 'srflx') ?? usable[0] ?? null
    }
    return this.peerAddr
  }

  /// 发握手对象的**全部目标**：已学到的 prflx 来源 + 全部候选（去重）。
  /// 手机只会对收到的 hello 做回应，所以宁可多发几个地址，也不能只发一个猜的。
  handshakeTargets() {
    const list = []
    const push = c => {
      if (typeof c.ip !== 'string' || typeof c.port !== 'number') return
      if (list.some(x => x.ip === c.ip && x.port === c.port)) return
      list.push({ ip: c.ip, port: c.port })
    }
    if (this.peerAddr !== null) push(this.peerAddr)
    for (const c of this.candidates ?? []) push(c)
    return list
  }

  sendHandshakeObj(obj) {
    const bytes = Buffer.from(HS_PREFIX + JSON.stringify(obj), 'utf8')
    for (const t of this.handshakeTargets()) this.sock.send(bytes, t.port, t.ip)
  }

  /// 等到对端首个入站包再启动握手（对端可能比我们晚进入会话）。
  /// 与 pro-active 的 `startHandshake()` 互斥：同一个会话只会走一条。
  ///
  /// 为什么需要：手机端 `P2pConnector.finish()` 要拿到 `_punched` 才进入握手；
  /// PC 若在 `punch()` 之后立刻发 hello，手机还没建好状态机 → hello 被丢 → HANDSHAKE_TIMEOUT。
  armHandshake() {
    if (this.hs !== null || this.closed) return
    this.armedHandshake = true
    this.log('p2p: 已武装握手（等对端首个入站包）')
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
      // 握手失败**不能关掉会话**：手机端一次超时会退出，但下次点连接会用一个新 UDP 端口
      // 再来；真机上把握手失败当致命错误会让 host 从此再也连不上（实测 HANDSHAKE_TIMEOUT
      // 之后 socket 被关，手机重连永远失败）。这里只丢弃本次握手状态，等对端重新出现。
      onFail: code => {
        this.log('p2p: 握手失败 ' + code + '（保留会话，等待对端重新发起）')
        this.hs = null
      },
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
