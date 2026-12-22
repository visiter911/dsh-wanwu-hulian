/** S1 verification: peers store, revocation, nonce single use. */

import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  NonceTable, ensureStateDir, findPeer, readPeers, readPolicy, revokePeer, statePaths,
  upsertPeer, writePeers,
} from '../src/state.js'

let failures = 0
function check(condition, what) {
  if (condition) console.log('  ok  ' + what)
  else { failures += 1; console.log('  FAIL ' + what) }
}

const home = await mkdtemp(join(tmpdir(), 'lan-bridge-'))
const paths = statePaths(home)
check(paths.peers.startsWith(home), 'state 路径落在 home 下')
await ensureStateDir(paths.dir)
check(true, '状态目录已创建')

const empty = await readPeers(paths.peers)
check(empty.peers.length === 0, 'peers.json 不存在时返回空表')

upsertPeer(empty, { deviceId: 'phone-a', pubKey: 'aaa', name: 'Phone A', pairedAt: 1, revoked: false })
upsertPeer(empty, { deviceId: 'phone-b', pubKey: 'bbb', name: 'Phone B', pairedAt: 2, revoked: false })
await writePeers(paths.peers, empty)

const reread = await readPeers(paths.peers)
check(reread.peers.length === 2, '两条配对持久化后读回')
check(findPeer(reread, 'phone-b').pubKey === 'bbb', '按 deviceId 能取回正确条目')

check(revokePeer(reread, 'phone-b') === true, '撤销已有设备返回 true')
check(findPeer(reread, 'phone-b').revoked === true, '撤销标记写入')
check(revokePeer(reread, 'phone-zzz') === false, '撤销未知设备返回 false')
check(reread.peers.length === 2, '撤销不删除记录')

// 审查 1.9.21 高 #2：配对准入改为 insert-only —— 已知 deviceId 直接拒绝，
// 否则局域网主机可以覆盖已配对设备的公钥（完成劫持），或让 revoked 的设备复活。
const rerun = upsertPeer(reread, { deviceId: 'phone-a', pubKey: 'AAA2', name: 'Phone A2', pairedAt: 3, revoked: false })
check(rerun === 'already-paired', '重复 deviceId 返回 already-paired')
check(findPeer(reread, 'phone-a').pubKey === 'aaa', '已配对设备的公钥不被覆盖')
check(reread.peers.length === 2, '拒绝重复不增加条目数')

await writeFile(paths.peers, '{ broken json', 'utf8')
let threw = false
try { await readPeers(paths.peers) } catch { threw = true }
check(threw === true, '损坏的 peers.json 报错而不是静默重置')

check((await readPolicy(paths.policy)) === undefined, 'policy.json 不存在时返回 undefined')
await writeFile(paths.policy, '{"allow":["session/*"]}', 'utf8')
check((await readPolicy(paths.policy)).allow[0] === 'session/*', 'policy.json 可读')
await writeFile(paths.policy, 'not json', 'utf8')
threw = false
try { await readPolicy(paths.policy) } catch { threw = true }
check(threw === true, '损坏的 policy.json 报错')

const table = new NonceTable()
const now = Date.now()
const issued = table.issue('phone-a', now, 60_000)
check(issued.value.length > 0, 'nonce 已签发')
check(table.consume('phone-a', issued.value, now) !== undefined, '首次消费成功')
check(table.consume('phone-a', issued.value, now) === undefined, '同一 nonce 不能二次使用')
check(table.consume('phone-b', issued.value, now) === undefined, '其它设备没有待消费 nonce')

const expired = table.issue('phone-c', now, 60_000)
check(table.consume('phone-c', expired.value, now + 61_000) === undefined, '过期 nonce 被拒')

const wrong = table.issue('phone-d', now, 60_000)
check(table.consume('phone-d', 'wrong-value', now) === undefined, '值不匹配的 nonce 被拒并作废')
check(table.consume('phone-d', wrong.value, now) === undefined, '作废后原值也不再可用')

await rm(home, { recursive: true, force: true })
console.log(failures === 0 ? 'PASS' : 'FAIL ' + String(failures))
if (failures !== 0) process.exitCode = 1
