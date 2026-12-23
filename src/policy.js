/**
 * Endpoint policy for the LAN bridge: which Remote endpoints a paired device may
 * reach, and which are refused no matter how a policy file is written.
 *
 * Defaults are deliberately narrow. The bridge exists to continue sessions and
 * read files, not to run commands: `shell/*`, `fs/writeFile`, `plugin/*`, and
 * settings mutation are remote execution or remote reconfiguration, and one
 * mistaken grant is a whole-machine takeover.
 *
 * @module dsh-lan-bridge/src/policy
 */

/** Endpoints allowed until `policy.json` says otherwise. */
export const DEFAULT_ALLOW = Object.freeze([
  // 流端点（1.9.32：手机 DshClient 走 /bridge/mux 订阅电脑会话时需要；
  // 只放行「读流」，不放行任何执行/写入类端点，见下方 HARD_DENY）。
  'session/follow',
  'workspace/follow',
  'sessionAutoResume/watch',
  // $events（全局事件瀑布）只有一个斜杠，靠 decideEndpoint 的精确特判放行；
  // 它只承载事件推送，不携带任何写能力。
  '$events',
  'session/list',
  'session/messages',
  'session/prompt',
  'session/cancel',
  'session/fork',
  'session/create',
  'session/rename',
  'session/archive',
  'session/unarchive',
  // rc2 把模型目录挪到 settings-controller 的 models 命名空间：新名是权威入口，
  // session/modelCatalog 保留为兼容别名（旧桌面端仍调它），两条都放行。
  'models/catalog',
  'session/modelCatalog',
  'models/initializeDefaultModel',
  'session/selectModel',
  'session/setReasoning',
  'fs/readFile',
  'fs/listTree',
  'workspace/list',
  'workspace/create',
  'settings/describe',
  'commands/list',
  'commands/execute',
  // ---- 0.3-rc4 手机实际会调、且**纯只读**的端点 ----
  // 手机 DshClient 订阅全局事件瀑布：0.3 里参考实现导出的名字是 `$events`，
  // 但真实 host 的 TypertGateway 只暴露标了 typertRemote 的服务方法，
  // `$events` 并不是任何一个 Remote 方法（真机报 no active Remote method exports），
  // 它对应的是 session-controller 的 `session/events`（按 request 分页取事件）。
  'session/events',
  // 目标/技能/定时任务目录：都是只读查询，不写入任何状态。
  'goals/get',
  'skills/list',
  'schedule/catalog',
])

/**
 * Refused regardless of `policy.json`: a broad allow entry (for example
 * `session/*`) must never silently pull one of these in.
 */
export const HARD_DENY_PREFIXES = Object.freeze([
  'shell/',
  'plugin/',
  'directoryPicker/',
])

/** Refused exactly, regardless of `policy.json`. */
export const HARD_DENY_EXACT = Object.freeze([
  'fs/writeFile',
  'fs/delete',
  'settings/update',
  'settings/replace',
  'settings/mutate',
])

/**
 * Match one endpoint against an entry: either the exact name or a `ns/*` prefix.
 * @param entry - an exact endpoint or a prefix entry ending in `/*`.
 * @param endpoint - the candidate `<namespace>/<method>`.
 * @returns whether the entry covers the endpoint.
 */
export function entryMatches(entry, endpoint) {
  if (entry.endsWith('/*')) {
    return endpoint.startsWith(entry.slice(0, -1))
  }
  return entry === endpoint
}

/**
 * Decide one call.
 * @param endpoint - `<namespace>/<method>` as the device sent it.
 * @param policy - the effective allow and deny lists.
 * @returns `{ allowed: true }` or `{ allowed: false, reason }`.
 */
export function decideEndpoint(endpoint, rawPolicy) {
  // 防御：调用方（P2pApp）在 state 未加载/文件缺失时可能传 undefined。
  // 缺 policy 一律按「空 allow 白名单」处理 —— 绝不能让 undefined 变成崩溃。
  const policy = rawPolicy ?? { allow: [], deny: [] }
  if (typeof endpoint !== 'string') {
    return { allowed: false, reason: 'malformed-endpoint' }
  }
  // $events 是**唯一**合法的无斜杠流名（全局事件瀑布，open 帧的 endpoint 就叫
  // '$events'）。只对它做精确特判：其它任何不含恰一个斜杠的名字仍然按格式拒绝，
  // 不让「没有斜杠」变成绕过 entry 匹配的通用口子。
  const globalEventStream = endpoint === '$events'
  if (!globalEventStream && endpoint.split('/').length !== 2) {
    return { allowed: false, reason: 'malformed-endpoint' }
  }
  for (const prefix of HARD_DENY_PREFIXES) {
    if (endpoint.startsWith(prefix)) return { allowed: false, reason: 'hard-deny-prefix' }
  }
  if (HARD_DENY_EXACT.includes(endpoint)) return { allowed: false, reason: 'hard-deny-exact' }
  const denied = (policy.deny ?? []).find(entry => entryMatches(entry, endpoint))
  if (denied !== undefined) return { allowed: false, reason: 'denied-by-policy:' + denied }
  const allowed = (policy.allow ?? []).find(entry => entryMatches(entry, endpoint))
  if (allowed === undefined) return { allowed: false, reason: 'not-in-allow-list' }
  // 无斜杠的 $events 已在这里通过了格式校验，但**仍然要**在 allow 里显式出现才会放行
  // （上面的 allowed.undefined 分支已经处理了「没配」），这里不再做任何特判。
  return { allowed: true }
}

/**
 * Merge a policy file over the defaults. `deny` wins over `allow`, and the
 * hard-deny lists apply afterwards in {@link decideEndpoint}.
 * @param file - parsed `policy.json`, or undefined when the file is absent.
 * @returns the effective policy.
 */
export function effectivePolicy(file) {
  if (file === undefined || file === null) {
    return { allow: [...DEFAULT_ALLOW], deny: [] }
  }
  const allow = Array.isArray(file.allow) ? file.allow.filter(isEntry) : [...DEFAULT_ALLOW]
  const deny = Array.isArray(file.deny) ? file.deny.filter(isEntry) : []
  return { allow, deny }
}

/** @returns whether the value is a usable policy entry. */
function isEntry(value) {
  return typeof value === 'string' && value.length > 0 && value.includes('/')
}
