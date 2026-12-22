/**
 * S4 policy: which streams a paired phone may open over /bridge/mux.
 *
 * DshClient 需要 列表(session/list) -> 打开(session/follow) -> 发消息(session/prompt)
 * -> 收流($events/session/follow) -> 停止(session/cancel) -> 工作区(workspace/follow)。
 * 本文件钉死这几条，并钉死「加了流不等于放松安全」：HARD_DENY 一条都不动、
 * $events 只有精确名能过格式校验、其它无斜杠名仍按 malformed 拒。
 *
 * 纯模块测试，不起服务器（policy.js 没有 IO）。
 */

import { fileURLToPath, pathToFileURL } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const policy = await import(pathToFileURL(join(here, '..', 'src', 'policy.js')).href)

let failures = 0
function check(condition, what) {
  if (condition) console.log('  ok  ' + what)
  else { failures += 1; console.log('  FAIL ' + what) }
}

const defaults = policy.effectivePolicy(undefined)

console.log('[1] 列表/打开/发消息/停止/工作区 follow 都放行')
for (const endpoint of [
  'session/list',
  'session/follow',
  'session/messages',
  'session/prompt',
  'session/cancel',
  'workspace/list',
  'workspace/follow',
  'sessionAutoResume/watch',
]) {
  check(policy.decideEndpoint(endpoint, defaults).allowed, endpoint + ' allowed by default')
}

console.log('[2] $events 精确放行，其它无斜杠名仍被格式拒绝')
check(policy.decideEndpoint('$events', defaults).allowed, '$events allowed (exact)')
for (const bad of ['events', 'Events', 'events$', '$EVENTS', ' $events', '$events ']) {
  const d = policy.decideEndpoint(bad, defaults)
  check(!d.allowed && d.reason === 'malformed-endpoint', bad + ' rejected as malformed-endpoint')
}
// 从 allow 里拿掉 $events：格式能过、但仍按「不在白名单」拒 —— 特判只解决格式，不放行。
const noEvents = policy.effectivePolicy({ allow: defaults.allow.filter(e => e !== '$events'), deny: [] })
const noEventsDecision = policy.decideEndpoint('$events', noEvents)
check(!noEventsDecision.allowed && noEventsDecision.reason === 'not-in-allow-list',
  '$events not allowed when not listed (format alone does not grant)')

console.log('[3] HARD_DENY 不变（即使 policy.json 把所有 * 都打开）')
const everything = policy.effectivePolicy({ allow: ['session/*', 'fs/*', 'shell/*', 'plugin/*', 'directoryPicker/*', 'settings/*', '$events'], deny: [] })
for (const endpoint of [
  'shell/run',
  'shell/ptyOpen',
  'plugin/invoke',
  'directoryPicker/open',
  'fs/writeFile',
  'fs/delete',
  'settings/update',
  'settings/replace',
  'settings/mutate',
]) {
  const d = policy.decideEndpoint(endpoint, everything)
  check(!d.allowed, endpoint + ' still hard-denied (' + d.reason + ')')
}
check(policy.decideEndpoint('fs/readFile', everything).allowed, 'fs/readFile can still be allowed')

console.log('[4] 流端点只在 open 时用；不受 deny 影响写法仍正确')
const denied = policy.effectivePolicy({ allow: defaults.allow, deny: ['session/follow'] })
check(!policy.decideEndpoint('session/follow', denied).allowed, 'deny wins over allow for a stream')
check(policy.decideEndpoint('session/list', denied).allowed, 'unrelated endpoint unaffected')

console.log('[5] 默认清单里没有执行/写入类条目')
for (const forbidden of ['shell/run', 'plugin/invoke', 'fs/writeFile', 'settings/update']) {
  check(!defaults.allow.includes(forbidden), forbidden + ' not listed by default')
}

if (failures > 0) { console.log('FAIL ' + failures); process.exit(1) }
console.log('PASS')
