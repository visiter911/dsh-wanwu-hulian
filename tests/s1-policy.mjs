/** S1 verification: endpoint policy, defaults, and hard denial. */

import { DEFAULT_ALLOW, decideEndpoint, effectivePolicy, entryMatches } from '../src/policy.js'

let failures = 0
function check(condition, what) {
  if (condition) console.log('  ok  ' + what)
  else { failures += 1; console.log('  FAIL ' + what) }
}

check(entryMatches('session/*', 'session/prompt'), '前缀条目命中同命名空间')
check(entryMatches('session/*', 'sessionX/prompt') === false, '前缀条目不跨命名空间')
check(entryMatches('session/list', 'session/list'), '精确条目命中')
check(entryMatches('session/list', 'session/list2') === false, '精确条目不命中近似名')

const base = effectivePolicy(undefined)
check(base.allow.length === DEFAULT_ALLOW.length, '无 policy.json 时使用默认白名单')
check(decideEndpoint('session/messages', base).allowed === true, '默认允许 session/messages')
check(decideEndpoint('fs/readFile', base).allowed === true, '默认允许 fs/readFile')

for (const banned of ['shell/run', 'shell/ptyOpen', 'fs/writeFile', 'fs/delete', 'plugin/install', 'settings/update', 'settings/mutate', 'directoryPicker/list']) {
  const decision = decideEndpoint(banned, { allow: ['*/*'], deny: [] })
  check(decision.allowed === false, '硬拒列表拦截 ' + banned + ' (' + (decision.reason ?? '?') + ')')
}

const wide = { allow: ['session/*', 'shell/*'], deny: [] }
check(decideEndpoint('session/prompt', wide).allowed === true, '宽 allow 放行同族端点')
check(decideEndpoint('shell/run', wide).allowed === false, '宽 allow 也拉不进硬拒端点')

const narrowed = { allow: ['session/*'], deny: ['session/prompt'] }
check(decideEndpoint('session/prompt', narrowed).allowed === false, 'deny 优先级高于 allow')
check(decideEndpoint('session/list', narrowed).allowed === true, 'deny 只影响命中的条目')

const unknownNs = effectivePolicy({ allow: ['unknown/*', 'session/list'] })
check(decideEndpoint('unknown/thing', unknownNs).allowed === true, 'policy.json 可显式放开新命名空间')
check(decideEndpoint('fs/readFile', unknownNs).allowed === false, '显式 allow 覆盖默认白名单而非叠加')

const malformed = effectivePolicy({ allow: ['no-slash', '', 42] })
check(malformed.allow.length === 0, '非法条目被过滤')
check(decideEndpoint('session/list', malformed).allowed === false, '非法条目过滤后无法命中')
check(decideEndpoint('no-namespace', malformed).allowed === false, '格式错误端点被拒')
check(decideEndpoint('a/b/c', malformed).allowed === false, '多段端点被拒')

console.log(failures === 0 ? 'PASS' : 'FAIL ' + String(failures))
if (failures !== 0) process.exitCode = 1
