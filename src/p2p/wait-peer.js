// src/p2p/wait-peer.js — 轮询对端候选（与 index.js 的插件入口分开，便于单测）。
import { fetchPeer } from './signaling.js'

/// 轮询 broker 直到对端注册并给出可用候选（或超时/取消）。
///
/// 为什么必须轮询：手机与电脑谁先起不定；`fetchPeer` 只调一次时，
/// 手机构建会话前电脑已经查过一次 null 就直接放弃，之后永远连不上。
///
/// @param options.brokerUrl  信令地址
/// @param options.peerId     对端 id
/// @param options.timeoutMs  总超时（默认 10 分钟；<=0 表示无限）
/// @param options.intervalMs  轮询间隔（默认 1 s）
/// @param options.isCancelled 取消判定（返回 true 即停止）
/// @returns 对端候选数组；超时/取消返回 null
export async function waitPeerCandidates({ brokerUrl, peerId, timeoutMs = 600_000, intervalMs = 1_000, log = () => {}, isCancelled = () => false, fetchPeerFn = fetchPeer } = {}) {
  const startedAt = Date.now()
  let lastHint = 0
  for (;;) {
    if (isCancelled()) return null
    let peer = null
    try {
      peer = await fetchPeerFn(brokerUrl, peerId)
    } catch (error) {
      log('查询对端失败（继续重试）：' + String(error?.message ?? error))
    }
    if (peer !== null && Array.isArray(peer.candidates) && peer.candidates.length > 0) {
      return peer.candidates
    }
    const elapsed = Date.now() - startedAt
    if (timeoutMs > 0 && elapsed >= timeoutMs) return null
    // 每 15 s 打一次进度，别把日志刷爆。
    if (Date.now() - lastHint >= 15_000) {
      lastHint = Date.now()
      log('仍在等待对端 ' + peerId + ' 注册（已等 ' + Math.round(elapsed / 1000) + ' s）')
    }
    await new Promise(r => setTimeout(r, intervalMs))
  }
}