// src/p2p/transport.js — 电脑端的 P2P 应用层：RPC 与 mux。
//
// 帧形状与手机端 dsh-flutter/lib/dsh/p2p_bridge_transport.dart 逐字一致：
//   手机 → 电脑：{ t:'req',   id, endpoint, args }      （RPC 请求）
//                { t:'mux',   payload: '<JSON 文本>' } （一条 mux 帧）
//   电脑 → 手机：{ t:'res',   id, ok, value | error }   （RPC 应答）
//                { t:'mux',   payload: '<JSON 文本>' } （一条 mux 回包帧）
//
// 安全：P2P 只是**换了一条承载**，鉴权成功后仍走 bridge 的白名单（decideEndpoint）；
// 不做任何放宽 —— 硬拒绝前缀、写权限限制全部沿用 LAN 桥接的 policy。
import { decideEndpoint } from '../policy.js'

export const P2P_RPC_TIMEOUT_MS = 30_000

/// mux 帧 id → 活动流（每个连接一份）。
class MuxStreams {
  constructor() {
    this.streams = new Map()
  }
  add(id, active) { this.streams.set(id, active) }
  get(id) { return this.streams.get(id) }
  delete(id) { this.streams.delete(id) }
  get size() { return this.streams.size }
  /// 停掉全部流（连接断开时调用）。
  closeAll() {
    for (const active of this.streams.values()) active.controller.abort()
    this.streams.clear()
  }
}

/// 一条 P2P 应用层连接：收 req/mux 帧，回 res/mux 帧。
///
/// @param options.send     发送一条可靠消息（文本）
/// @param options.gateway  LAN 桥接同款的 { invoke, stream } 访问器
/// @param options.policy   已生效的白名单（effectivePolicy 的产物）
/// @param options.log      日志回调
function describeShape(value) {
  if (value === null || value === undefined) return 'null'
  if (Array.isArray(value)) return 'array[' + String(value.length) + ']'
  if (typeof value !== 'object') return typeof value
  const keys = Object.keys(value)
  return '{' + keys.slice(0, 6).join(',') + (keys.length > 6 ? ',more' : '') + '}'
}

export class P2pApp {
  constructor({ send, gateway, policy, log = () => {} } = {}) {
    this.send = send
    this.gateway = gateway
    this.policy = policy
    this.log = log
    this.mux = new MuxStreams()
    this.nextRpcId = 1
    this.closed = false
  }

  /// 收到一条可靠消息（已解除分片）。
  onMessage(text) {
    if (this.closed) return
    let msg
    try {
      msg = JSON.parse(text)
    } catch {
      this.log('p2p: 非 JSON 消息，丢弃')
      return
    }
    if (msg === null || typeof msg !== 'object') return
    switch (msg.t) {
      case 'req':
        // handleReq 是 async：必须显式吞掉 rejection，否则会变成 unhandledRejection，
        // 在真实 DSH host 里会打挂整个进程（实测 `dsh: fatal load failure`）。
        void this.handleReq(msg).catch(error => {
          this.log('p2p: req 处理异常 ' + String(error?.message ?? error))
        })
        break
      case 'mux':
        this.handleMux(msg)
        break
      default:
        this.log('p2p: 未知帧类型 ' + String(msg.t))
    }
  }

  /// RPC：先过白名单，再调 gateway.invoke。
  async handleReq(msg) {
    const id = typeof msg.id === 'number' ? msg.id : 0
    const endpoint = typeof msg.endpoint === 'string' ? msg.endpoint : ''
    const args = msg.args !== null && typeof msg.args === 'object' ? msg.args : {}
    const startedAt = Date.now()
    this.log('p2p: req#' + String(id) + ' ' + endpoint + ' keys=' + JSON.stringify(Object.keys(args)))
    const decision = decideEndpoint(endpoint, this.policy)
    if (!decision.allowed) {
      this.log('p2p: 拒绝 ' + endpoint + ' (' + decision.reason + ')')
      this.reply({ t: 'res', id, ok: false, error: { code: 'forbidden', message: 'endpoint not allowed: ' + endpoint } })
      return
    }
    if (this.gateway === undefined) {
      this.reply({ t: 'res', id, ok: false, error: { code: 'bridge-down', message: 'gateway unavailable' } })
      return
    }
    try {
      const slash = endpoint.indexOf('/')
      const value = await this.gateway.invoke({
        namespace: slash < 0 ? endpoint : endpoint.slice(0, slash),
        method: slash < 0 ? '' : endpoint.slice(slash + 1),
        args,
      })
      this.reply({ t: 'res', id, ok: true, value: value ?? {} })
      this.log('p2p: req#' + String(id) + ' ' + endpoint + ' OK ms=' + String(Date.now() - startedAt) + ' shape=' + describeShape(value))
    } catch (error) {
      const code = (error && error.code) || 'internal'
      const message = error instanceof Error ? error.message : String(error)
      this.reply({ t: 'res', id, ok: false, error: { code, message } })
      this.log('p2p: req#' + String(id) + ' ' + endpoint + ' FAILED ms=' + String(Date.now() - startedAt) + ' code=' + code + ' msg=' + message)
    }
  }

  reply(frame) {
    if (this.closed) return
    try {
      this.send(JSON.stringify(frame))
    } catch (error) {
      this.log('p2p: 回包失败 ' + String(error))
    }
  }

  /// 把一条 mux 帧写回手机端（与 LAN 桥接的 `send` 同一语义）。
  sendMuxFrame(frame) {
    this.reply({ t: 'mux', payload: JSON.stringify(frame) })
  }

  /// mux：与 lan-bridge 的 serveMuxSocket 等价的流循环。
  handleMux(msg) {
    this.log('p2p: mux in')

    const payload = msg.payload
    let frame
    try {
      frame = typeof payload === 'string' ? JSON.parse(payload) : payload
    } catch {
      return
    }
    if (frame === null || typeof frame !== 'object' || Array.isArray(frame)) return
    const streamId = frame.streamId
    if (typeof streamId !== 'string' || streamId.length === 0) return
    switch (frame.type) {
      case 'open': {
        if (this.mux.get(streamId) !== undefined) return
        const endpoint = frame.endpoint
        if (typeof endpoint !== 'string' || endpoint.length === 0) {
          this.sendMuxFrame({ type: 'open-failed', streamId, error: { code: 'bad-request', message: 'open needs an endpoint' } })
          return
        }
        const decision = decideEndpoint(endpoint, this.policy)
        if (!decision.allowed) {
          this.log('p2p: 拒绝流 ' + endpoint + ' (' + decision.reason + ')')
          this.sendMuxFrame({ type: 'open-failed', streamId, error: { code: 'forbidden', message: 'endpoint not allowed: ' + endpoint } })
          return
        }
        const body = frame.payload
        const args = body !== null && typeof body === 'object' && body.args !== null && typeof body.args === 'object' ? body.args : {}
        const active = { controller: new AbortController(), iterator: undefined }
        this.mux.add(streamId, active)
        void this.pump(streamId, endpoint, args, active)
        return
      }
      case 'cancel': {
        const active = this.mux.get(streamId)
        if (active !== undefined) {
          active.controller.abort()
          this.mux.delete(streamId)
        }
        return
      }
      case 'end':
        return
      default:
        return
    }
  }

  /// 打开一条逻辑流并把条目逐条写回（与 lan-bridge pump 逐条对齐）。
  async pump(streamId, endpoint, args, active) {
    let iterator
    let opened = false
    try {
      const gateway = this.gateway
      if (gateway === undefined) {
        this.sendMuxFrame({ type: 'open-failed', streamId, error: { code: 'bridge-down', message: 'gateway unavailable' } })
        return
      }
      const slash = endpoint.indexOf('/')
      const source = await gateway.stream({
        namespace: slash < 0 ? endpoint : endpoint.slice(0, slash),
        method: slash < 0 ? '' : endpoint.slice(slash + 1),
        args,
        signal: active.controller.signal,
      })
      iterator = source[Symbol.asyncIterator]()
      active.iterator = iterator
      opened = true
      while (!active.controller.signal.aborted) {
        const next = await iterator.next()
        if (next.done === true) break
        this.sendMuxFrame({ type: 'item', streamId, value: next.value })
      }
      if (active.controller.signal.aborted) return
      this.sendMuxFrame({ type: 'end', streamId, reason: 'completed' })
    } catch (error) {
      if (active.controller.signal.aborted) return
      const message = error instanceof Error ? error.message : String(error)
      this.log('p2p 流 ' + streamId + ' 失败: ' + message)
      const terminal = opened
        ? { type: 'end', streamId, reason: 'error', error: { code: 'upstream-error', message } }
        : { type: 'open-failed', streamId, error: { code: 'upstream-error', message } }
      this.sendMuxFrame(terminal)
    } finally {
      if (active.iterator === iterator) {
        active.iterator = undefined
        if (active.controller.signal.aborted && iterator !== undefined) {
          try { await iterator.return?.() } catch {}
        }
      }
      this.mux.delete(streamId)
    }
  }

  close() {
    this.closed = true
    this.mux.closeAll()
  }
}
