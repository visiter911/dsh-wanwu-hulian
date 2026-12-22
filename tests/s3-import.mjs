/**
 * S3 end-to-end: import a real phone session through a stub persistence and
 * verify the sequence a real Host would perform — create, append, flush, close.
 *
 * The stub records calls in order and enforces the real backend's contract:
 * append must start at the stored next seq, create refuses an occupied id, and
 * flush is the durability barrier.
 */

import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { importPhoneSession } from '../src/import-session.js'

let failures = 0
function check(condition, what) {
  if (condition) console.log('  ok  ' + what)
  else { failures += 1; console.log('  FAIL ' + what) }
}

const here = dirname(fileURLToPath(import.meta.url))
const text = readFileSync(join(here, '..', 'fixtures', 'phone-session.jsonl'), 'utf8')

/** Persistence stub that enforces the documented handle contract. */
function createPersistence() {
  const sessions = new Map()
  const calls = []
  return {
    sessions,
    calls,
    async create(header) {
      calls.push('create:' + header.id)
      if (sessions.has(header.id)) throw new Error('SessionAlreadyExistsError ' + header.id)
      const store = { header, events: [], flushed: false, closed: false }
      sessions.set(header.id, store)
      return {
        async append(events) {
          calls.push('append:' + String(events.length))
          if (store.closed) throw new Error('SessionHandleClosedError')
          if (events.length === 0) return
          if (events[0].seq !== store.events.length) {
            throw new Error('append first seq ' + String(events[0].seq) + ' != next ' + String(store.events.length))
          }
          store.events.push(...events)
        },
        async flush() {
          calls.push('flush')
          store.flushed = true
        },
        async close() {
          calls.push('close')
          store.closed = true
        },
      }
    },
  }
}

const persistence = createPersistence()
const result = await importPhoneSession(persistence, {
  text,
  sessionId: 'session-imported-e2e',
  cwd: process.env.USERPROFILE ?? tmpdir(),
  createdAt: 1795605000000,
})
console.log('calls = ' + persistence.calls.join(' -> '))

check(persistence.calls[0] === 'create:session-imported-e2e', '先 create')
check(persistence.calls.includes('flush'), 'append 之后 flush（durability barrier）')
check(persistence.calls[persistence.calls.length - 1] === 'close', '最后 close')
check(result.sessionId === 'session-imported-e2e', '返回新会话 id')
check(result.eventCount === 15, '导入 15 条事件')
check(result.dropped === 0, 'fixture 里没有无法建模的事件')

const stored = persistence.sessions.get('session-imported-e2e')
check(stored.events.length === result.eventCount, '事件全部落进 store')
check(stored.flushed === true, 'store 标记为已 flush')

let seqOk = true
stored.events.forEach((event, index) => { if (event.seq !== index) seqOk = false })
check(seqOk, 'store 内 seq 连续')

const types = stored.events.map(event => event.type)
check(types[0] === 'permission/preset', '配置事件在最前')
check(types.includes('assistant/message'), '助手消息已导入')

// 重复导入同一 id 必须被拒
let threw = false
try {
  await importPhoneSession(persistence, {
    text, sessionId: 'session-imported-e2e', cwd: process.env.USERPROFILE ?? tmpdir(), createdAt: 1795605000001,
  })
} catch (error) {
  threw = true
}
check(threw === true, '重复导入同一 id 被拒（create 冲突）')

// 空日志不应 crash
const empty = await importPhoneSession(createPersistence(), {
  text: '', sessionId: 'session-empty', cwd: process.env.USERPROFILE ?? tmpdir(), createdAt: 1795605000002,
})
check(empty.eventCount === 3, '空日志只得到三条配置事件')
check(empty.dropped === 0, '空日志无丢弃')

console.log(failures === 0 ? 'PASS' : 'FAIL ' + String(failures))
if (failures !== 0) process.exitCode = 1
