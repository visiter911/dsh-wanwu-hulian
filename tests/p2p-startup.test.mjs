// tests/p2p-startup.test.mjs — 启动轮询与 policy 来源（不依赖真实 broker）。
import assert from 'node:assert/strict'
import test from 'node:test'

import { waitPeerCandidates } from '../src/p2p/wait-peer.js'
import { decideEndpoint } from '../src/policy.js'

test('轮询：第一次 null、第二次拿到候选就返回（手机晚启动场景）', async () => {
  let calls = 0
  const logs = []
  const candidates = await waitPeerCandidates({
    brokerUrl: 'http://127.0.0.1:1',
    peerId: 'android-phone',
    timeoutMs: 5_000,
    intervalMs: 10,
    log: m => logs.push(m),
    fetchPeerFn: async () => {
      calls += 1
      if (calls < 3) return null
      return { peerId: 'android-phone', candidates: [{ ip: '203.0.113.7', port: 7000, type: 'srflx' }] }
    },
  })
  assert.equal(calls, 3, 'should poll until peer appears')
  assert.deepEqual(candidates, [{ ip: '203.0.113.7', port: 7000, type: 'srflx' }])
})

test('轮询：超时返回 null（不无限等）', async () => {
  const started = Date.now()
  const out = await waitPeerCandidates({
    brokerUrl: 'http://127.0.0.1:1',
    peerId: 'android-phone',
    timeoutMs: 120,
    intervalMs: 20,
    fetchPeerFn: async () => null,
  })
  assert.equal(out, null)
  assert.ok(Date.now() - started >= 100, 'should wait roughly timeout')
})

test('轮询：取消立即停止', async () => {
  let n = 0
  const out = await waitPeerCandidates({
    brokerUrl: 'http://127.0.0.1:1',
    peerId: 'android-phone',
    timeoutMs: 0,
    intervalMs: 5,
    isCancelled: () => { n += 1; return n > 3 },
    fetchPeerFn: async () => null,
  })
  assert.equal(out, null)
  assert.ok(n <= 5)
})

test('state.policy 生效：policy.json 里 deny 的端点必须被拒', () => {
  // 模拟 state.policy（policy.json 合并后的产物）：默认 allow，但显式 deny session/list。
  const policy = { allow: ['models/catalog', 'session/list'], deny: ['session/list'] }
  assert.equal(decideEndpoint('session/list', policy).allowed, false)
  assert.equal(decideEndpoint('models/catalog', policy).allowed, true)
  // 硬拒绝前缀即使在 allow 里也不放行。
  const wide = { allow: ['shell/run'], deny: [] }
  assert.equal(decideEndpoint('shell/run', wide).allowed, false)
})
