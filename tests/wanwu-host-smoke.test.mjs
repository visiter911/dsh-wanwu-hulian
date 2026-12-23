// tests/wanwu-host-smoke.test.mjs — 真实 host 启动面的 smoke（不依赖手机/网络）。
//
// 覆盖两个真机踩到的坑：
//  1. `loadBridgeState` 没被调用 -> `state.policy` undefined -> 第一条 RPC 就 TypeError；
//  2. policy 未就绪时就把 P2P 会话建起来 -> 第一帧 RPC 必然撞上空 policy。
import assert from 'node:assert/strict'
import test from 'node:test'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { createBridgeState, loadBridgeState } from '../index.js'
import { decideEndpoint } from '../src/policy.js'

test('loadBridgeState 之后 state.policy 一定有 allow/deny 数组', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'wanwu-smoke-'))
  try {
    const state = createBridgeState({ paths: { dir, peers: join(dir, 'peers.json'), policy: join(dir, 'policy.json') } })
    assert.equal(state.policy, undefined, '初始必须未加载（这正是真机崩溃的起点）')
    const loaded = await loadBridgeState(state)
    assert.ok(Array.isArray(loaded.policy.allow), 'allow 必须是数组')
    assert.ok(Array.isArray(loaded.policy.deny), 'deny 必须是数组')
    assert.ok(loaded.policy.allow.length > 0, '默认 allow 不应为空（否则所有 RPC 被拒）')
    // 关键回归：undefined policy 曾让 decideEndpoint 抛 TypeError
    assert.doesNotThrow(() => decideEndpoint('session/list', undefined))
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('policy 未加载时 RPC 一律被拒（不会 crash，也不会放行）', () => {
  const decision = decideEndpoint('session/list', undefined)
  assert.equal(decision.allowed, false)
})

test('真实 host 形态：读回 policy.json 的 allow 生效', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'wanwu-smoke2-'))
  try {
    await writeFile(join(dir, 'policy.json'), JSON.stringify({ allow: ['session/list'], deny: [] }), 'utf8')
    const state = createBridgeState({ paths: { dir, peers: join(dir, 'peers.json'), policy: join(dir, 'policy.json') } })
    await loadBridgeState(state)
    assert.equal(decideEndpoint('session/list', state.policy).allowed, true)
    assert.equal(decideEndpoint('session/prompt', state.policy).allowed, false)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
