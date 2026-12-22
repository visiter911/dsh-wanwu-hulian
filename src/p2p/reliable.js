// src/p2p/reliable.js — 手机端 KernelReliable 层的**逐字等价**实现。
//
// 线上编码（必须与手机 dsh-flutter/lib/dsh/p2p/reliable.dart 逐字节一致）：
//   §8 帧明文 = 8B 头 + base64(载荷片段)
//     头: ver(1)=1 | kind(1) | msgId(2) | idx(2) | total(2)  —— 全为大端
//     kind: 0 DATA / 1 ACK / 2 NACK（ACK/NACK 载荷为空）
//
// 语义（对齐手机端实现）：
//   * 分片级 ACK：收到一片就回 ACK；ACK 丢失由发送方定时重发未确认分片兜底；
//   * 无滑动窗口：一次发全部片；
//   * 接收端去重：同一 (msgId, idx) 只存一次，重复 DATA 只回 ACK；
//   * 发送侧超时重发：每 ackTimeout 一轮，重试次数 > maxRetries 且一片都没确认就放弃。

/// 一条 §8 帧里允许的本层明文上限（含 8B 头）。
export const RELIABLE_MTU = 1200
/// 单条逻辑消息上限（重组后的字节数）。
export const RELIABLE_MAX_MESSAGE_BYTES = 4 * 1024 * 1024

const HEADER_BYTES = 8
const VER = 1
const KIND_DATA = 0
const KIND_ACK = 1
const KIND_NACK = 2

/// 编码一片：返回 UTF-8/ASCII 文本（头是 ASCII 字节，载荷是 base64）。
export function encodeFrame(kind, msgId, idx, total, payloadBytes) {
  const head = Buffer.alloc(HEADER_BYTES)
  head[0] = VER
  head[1] = kind
  head[2] = (msgId >> 8) & 0xff
  head[3] = msgId & 0xff
  head[4] = (idx >> 8) & 0xff
  head[5] = idx & 0xff
  head[6] = (total >> 8) & 0xff
  head[7] = total & 0xff
  const body = payloadBytes.length === 0 ? '' : Buffer.from(payloadBytes).toString('base64')
  return head.toString('latin1') + body
}

/// 解析一片：返回 { ver, kind, msgId, idx, total, body }，非法返回 null。
/// 头字节按 **codeUnits** 语义读（与手机端 `plain.codeUnits` 一致：逐字节 ASCII）。
export function decodeFrame(plain) {
  if (typeof plain !== 'string' || plain.length < HEADER_BYTES) return null
  const head = plain.slice(0, HEADER_BYTES)
  const ver = head.charCodeAt(0)
  if (ver !== VER) return null
  return {
    ver,
    kind: head.charCodeAt(1),
    msgId: (head.charCodeAt(2) << 8) | head.charCodeAt(3),
    idx: (head.charCodeAt(4) << 8) | head.charCodeAt(5),
    total: (head.charCodeAt(6) << 8) | head.charCodeAt(7),
    body: plain.slice(HEADER_BYTES),
  }
}

class Pending {
  constructor(msgId, total) {
    this.msgId = msgId
    this.total = total
    this.parts = new Map()
    this.lastActivity = Date.now()
  }
  get have() { return this.parts.size }
}

/// 可靠消息通道（电脑端）。
export class ReliableChannel {
  constructor({ send, onMessage, mtu = RELIABLE_MTU, ackTimeoutMs = 2000, maxRetries = 4, tickMs = 200 } = {}) {
    if (typeof send !== 'function') throw new Error('ReliableChannel: send required')
    this.send = send
    this.onMessage = onMessage ?? (() => {})
    this.mtu = mtu
    this.ackTimeoutMs = ackTimeoutMs
    this.maxRetries = maxRetries
    this.tickMs = tickMs
    this.nextMsgId = 1
    this.incoming = new Map()
    this.outgoing = new Map()
    this.outgoingAt = new Map()
    this.retries = new Map()
    this.acked = new Map()
    this.tick = null
    this.closed = false
    this.delivered = 0
    this.retransmits = 0
  }

  get isClosed() { return this.closed }

  /// 发一条 UTF-8 文本消息；返回 msgId。
  sendText(text) { return this.sendMessage(Buffer.from(String(text), 'utf8')) }

  /// 发一条逻辑消息（自动分片）。
  sendMessage(payload) {
    if (this.closed) throw new Error('channel closed')
    const bytes = Buffer.isBuffer(payload) ? payload : Buffer.from(payload)
    if (bytes.length > RELIABLE_MAX_MESSAGE_BYTES) throw new Error('消息超过上限')
    // base64 膨胀 4/3：每片载荷字节 = (mtu - 头) * 3 / 4，向下取整到 3 的倍数。
    const bodyChars = this.mtu - HEADER_BYTES
    const perPart = Math.floor(bodyChars / 4) * 3
    if (perPart <= 0) throw new Error('mtu 过小')
    const total = bytes.length === 0 ? 1 : Math.ceil(bytes.length / perPart)
    const msgId = this.allocMsgId()
    const parts = []
    for (let i = 0; i < total; i += 1) {
      const from = i * perPart
      const to = Math.min(from + perPart, bytes.length)
      parts.push(from >= bytes.length ? Buffer.alloc(0) : bytes.subarray(from, to))
    }
    this.outgoing.set(msgId, parts)
    this.acked.set(msgId, new Set())
    this.retries.set(msgId, 0)
    this.outgoingAt.set(msgId, Date.now())
    this.emitAll(msgId, parts)
    this.ensureTick()
    return msgId
  }

  allocMsgId() {
    for (let i = 0; i < 65536; i += 1) {
      const id = this.nextMsgId
      this.nextMsgId = id >= 0xffff ? 1 : id + 1
      if (!this.outgoing.has(id) && !this.incoming.has(id)) return id
    }
    throw new Error('msgId 用尽')
  }

  emitAll(msgId, parts) {
    for (let i = 0; i < parts.length; i += 1) {
      this.send(encodeFrame(KIND_DATA, msgId, i, parts.length, parts[i]))
    }
  }

  /// 底层每收到一条 §8 明文帧就调这里。
  onFrame(plain) {
    if (this.closed || typeof plain !== 'string' || plain.length === 0) return
    const f = decodeFrame(plain)
    if (f === null) return
    const { kind, msgId, idx, total, body } = f
    if (kind === KIND_ACK || kind === KIND_NACK) {
      const parts = this.outgoing.get(msgId)
      if (parts === undefined) return
      if (kind === KIND_ACK) {
        this.acked.get(msgId)?.add(idx)
        if ((this.acked.get(msgId)?.size ?? 0) >= parts.length) {
          this.outgoing.delete(msgId)
          this.outgoingAt.delete(msgId)
          this.retries.delete(msgId)
          this.acked.delete(msgId)
        }
      } else if (idx < parts.length) {
        this.retransmits += 1
        this.send(encodeFrame(KIND_DATA, msgId, idx, parts.length, parts[idx]))
      }
      return
    }
    if (kind !== KIND_DATA || total === 0 || idx >= total) return
    let payload
    if (body.length === 0) {
      payload = Buffer.alloc(0)
    } else {
      try {
        payload = Buffer.from(body, 'base64')
      } catch {
        return
      }
    }
    // 收到就回 ACK（分片级确认）。
    this.send(encodeFrame(KIND_ACK, msgId, idx, total, Buffer.alloc(0)))
    const pending = this.incoming.get(msgId) ?? new Pending(msgId, total)
    pending.lastActivity = Date.now()
    if (!pending.parts.has(idx)) pending.parts.set(idx, payload)
    if (pending.have === pending.total) {
      this.incoming.delete(msgId)
      const chunks = []
      for (let i = 0; i < pending.total; i += 1) {
        const p = pending.parts.get(i)
        if (p !== undefined) chunks.push(p)
      }
      this.delivered += 1
      this.onMessage(Buffer.concat(chunks).toString('utf8'))
    } else {
      this.incoming.set(msgId, pending)
    }
  }

  ensureTick() {
    if (this.tick !== null || this.closed) return
    this.tick = setInterval(() => {
      if (this.closed) { clearInterval(this.tick); this.tick = null; return }
      const now = Date.now()
      for (const msgId of [...this.outgoing.keys()]) {
        if (now - this.outgoingAt.get(msgId) < this.ackTimeoutMs) continue
        const n = (this.retries.get(msgId) ?? 0) + 1
        const parts = this.outgoing.get(msgId)
        const acked = this.acked.get(msgId) ?? new Set()
        if (n > this.maxRetries && acked.size === 0) {
          this.outgoing.delete(msgId)
          this.outgoingAt.delete(msgId)
          this.retries.delete(msgId)
          this.acked.delete(msgId)
          continue
        }
        this.retries.set(msgId, n)
        this.outgoingAt.set(msgId, now)
        for (let i = 0; i < parts.length; i += 1) {
          if (acked.has(i)) continue
          this.retransmits += 1
          this.send(encodeFrame(KIND_DATA, msgId, i, parts.length, parts[i]))
        }
      }
      for (const p of this.incoming.values()) {
        if (now - p.lastActivity < this.ackTimeoutMs) continue
        for (let i = 0; i < p.total; i += 1) {
          if (!p.parts.has(i)) this.send(encodeFrame(KIND_NACK, p.msgId, i, p.total, Buffer.alloc(0)))
        }
        p.lastActivity = now
      }
      if (this.outgoing.size === 0 && this.incoming.size === 0) {
        clearInterval(this.tick)
        this.tick = null
      }
    }, this.tickMs)
    if (this.tick.unref) this.tick.unref()
  }

  stats() {
    return { nextMsgId: this.nextMsgId, pending: this.incoming.size, unacked: this.outgoing.size, delivered: this.delivered, retransmits: this.retransmits }
  }

  close() {
    this.closed = true
    if (this.tick !== null) clearInterval(this.tick)
    this.tick = null
    this.outgoing.clear()
    this.incoming.clear()
  }
}
