// tests/wanwu-gateway-peer.test.mjs — gateway 调用必须带 peer 的回归测试。
// 真机根因：只传 {namespace,method,args} -> host 侧读 undefined 的 `signal`，1ms 失败。
import assert from 'node:assert/strict'
import test from 'node:test'

import { withPeerScope } from '../index.js'

const PEER = { principal: { kind: 'owner' } }

function mockGateway() {
  const seen = []
  return {
    seen,
    invoke: async request => { seen.push({ kind: 'invoke', request }); return { ok: true } },
    stream: async request => { seen.push({ kind: 'stream', request }); return { ok: true } },
  }
}

test('invoke 带上 peer', async () => {
  const gw = mockGateway()
  const scoped = withPeerScope(gw, PEER)
  await scoped.invoke({ namespace: 'session', method: 'list', args: {} })
  assert.equal(gw.seen[0].request.peer, PEER)
  assert.equal(gw.seen[0].request.namespace, 'session')
  assert.equal(gw.seen[0].request.method, 'list')
})

test('stream 也带上 peer', () => {
  const gw = mockGateway()
  const scoped = withPeerScope(gw, PEER)
  scoped.stream({ namespace: 'session', method: 'prompt', args: {} })
  assert.equal(gw.seen[0].kind, 'stream')
  assert.equal(gw.seen[0].request.peer, PEER)
})

test('没有 peer 时原样透传（不伪造）', () => {
  const gw = mockGateway()
  assert.equal(withPeerScope(gw, undefined), gw)
})

test('gateway 不存在时返回 undefined（调用方据此回 bridge-down）', () => {
  assert.equal(withPeerScope(undefined, PEER), undefined)
})
