// tests/wanwu-gateway-peer.test.mjs — gateway 调用必须带 peer 的回归测试。
// 真机根因：只传 {namespace,method,args} -> host 侧读 undefined 的 `signal`，1ms 失败。
import assert from 'node:assert/strict'
import test from 'node:test'

import { withPeerScope, normalizeArgs } from '../index.js'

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

// ---- args 形状映射（0.3-rc4 生成式严格反射按参数名校验）----

test('commands/list：手机发 {request:{agentId}} -> 规整成位置参数 {agentId}', () => {
  const out = normalizeArgs('commands/list', { request: { agentId: 'sess-1' } })
  assert.deepEqual(out, { agentId: 'sess-1' })
})

test('goals/get：同样解包 agentId', () => {
  assert.deepEqual(normalizeArgs('goals/get', { request: { agentId: 's' } }), { agentId: 's' })
  // 已经是正确形状时保持不变
  assert.deepEqual(normalizeArgs('goals/get', { agentId: 's' }), { agentId: 's' })
})

test('拿不到 agentId 时原样透传（让真实 gateway 给出准确报错，不伪造）', () => {
  const args = { request: {} }
  assert.equal(normalizeArgs('commands/list', args), args)
})

test('其它端点（skills/list、session/prompt）不被改动', () => {
  const a = { request: {} }
  assert.equal(normalizeArgs('skills/list', a), a)
  const b = { request: { text: 'hi' } }
  assert.equal(normalizeArgs('session/prompt', b), b)
})

test('invoke 经过 withPeerScope 时 args 已被规整', async () => {
  const seen = []
  const gw = { invoke: async r => { seen.push(r); return {} }, stream: () => {} }
  await withPeerScope(gw, PEER).invoke({ namespace: 'commands', method: 'list', args: { request: { agentId: 'x' } } })
  assert.deepEqual(seen[0].args, { agentId: 'x' })
  assert.equal(seen[0].peer, PEER)
})