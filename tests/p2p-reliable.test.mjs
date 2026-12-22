// tests/p2p-reliable.test.mjs — 可靠层跨片/丢包重传（与手机端可靠层逐字对齐）。
import assert from 'node:assert/strict'
import test from 'node:test'

import { ReliableChannel, encodeFrame, decodeFrame, RELIABLE_MTU } from '../src/p2p/reliable.js'

/// 一对互相连线的通道；`lossy` 可丢弃指定帧。
function pair({ drop = () => false } = {}) {
  const a2b = []
  const b2a = []
  const A = new ReliableChannel({ send: frame => a2b.push(frame), ackTimeoutMs: 200, tickMs: 20 })
  const got = []
  const B = new ReliableChannel({ send: frame => b2a.push(frame), onMessage: text => got.push(text), ackTimeoutMs: 200, tickMs: 20 })
  const drain = () => {
    let guard = 0
    while ((a2b.length > 0 || b2a.length > 0) && guard < 100000) {
      guard += 1
      const f1 = a2b.shift()
      if (f1 !== undefined && !drop(f1)) B.onFrame(f1)
      const f2 = b2a.shift()
      if (f2 !== undefined && !drop(f2)) A.onFrame(f2)
    }
  }
  return { A, B, got, drain }
}

test('编码头逐字节：ver=1 | kind | msgId | idx | total（大端）', () => {
  const frame = encodeFrame(0, 0x1234, 0x0007, 0x0009, Buffer.from('abc'))
  assert.deepEqual([...frame.slice(0, 8)].map(c => c.charCodeAt(0)), [1, 0, 0x12, 0x34, 0x00, 0x07, 0x00, 0x09])
  assert.equal(frame.slice(8), Buffer.from('abc').toString('base64'))
  assert.deepEqual(decodeFrame(frame).msgId, 0x1234)
})

test('单条小消息一轮送达', () => {
  const { A, B, got, drain } = pair()
  A.sendText('hello 万物互联')
  drain()
  assert.equal(got.length, 1)
  assert.equal(got[0], 'hello 万物互联')
})

test('超过 MTU 的大消息自动分片并正确重组（中文不坏）', () => {
  const { A, B, got, drain } = pair()
  const big = '中文分片测试'.repeat(400)   // ~2.7KB UTF-8，跨 3 片
  A.sendText(big)
  drain()
  assert.equal(got.length, 1)
  assert.equal(got[0], big)
})

test('丢一片后重传补齐（NACK/超时重发）', async () => {
  let droppedOnce = false
  const p = pair({
    drop: f => {
      if (droppedOnce) return false
      const d = decodeFrame(f)
      if (d !== null && d.kind === 0 && d.idx === 1) { droppedOnce = true; return true }
      return false
    },
  })
  const big = 'x'.repeat(RELIABLE_MTU * 3)
  p.A.sendText(big)
  p.drain()
  // 第一轮缺片：等定时器触发重发后再 drain
  for (let i = 0; i < 40 && p.got.length === 0; i += 1) {
    await new Promise(r => setTimeout(r, 25))
    p.drain()
  }
  assert.equal(p.got.length, 1)
  assert.equal(p.got[0], big)
  assert.ok(p.A.retransmits > 0, 'should retransmit the dropped slice')
  p.A.close(); p.B.close()
})

test('重复 DATA 片不重复交付（去重）', () => {
  // 分片消息：把每一片重发 3 次，接收端仍只交付 1 条（重复片只回 ACK）。
  const frames = []
  const A = new ReliableChannel({ send: f => frames.push(f), ackTimeoutMs: 5000, tickMs: 1000 })
  const A2 = A
  const got = []
  const B = new ReliableChannel({ send: () => {}, onMessage: t => got.push(t), ackTimeoutMs: 5000, tickMs: 1000 })
  A2.sendText('y'.repeat(RELIABLE_MTU * 2))
  for (const f of frames) { B.onFrame(f); B.onFrame(f); B.onFrame(f) }
  assert.equal(got.length, 1)
  A.close(); B.close()
})
