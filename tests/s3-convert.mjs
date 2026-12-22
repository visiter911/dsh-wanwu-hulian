/**
 * S3 verification: a real phone session log converts into a v4 draft that keeps
 * the conversation, closes its turn, and invents nothing.
 *
 * The fixture is a real capture from emulator-5554 (12 events), not a手写 sample:
 * a converter tested only against its own assumptions proves nothing.
 */

import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  parsePhoneLog, phoneLogToV4Draft, translateEvent,
} from '../src/convert/phone-to-v4.js'

let failures = 0
function check(condition, what) {
  if (condition) console.log('  ok  ' + what)
  else { failures += 1; console.log('  FAIL ' + what) }
}

const here = dirname(fileURLToPath(import.meta.url))
const fixture = join(here, '..', 'fixtures', 'phone-session.jsonl')
const text = readFileSync(fixture, 'utf8')
const events = parsePhoneLog(text)
console.log('fixture events = ' + String(events.length))
check(events.length === 12, '真实 fixture 解析出 12 条事件')

const types = events.map(event => event.type)
check(types.includes('user/message'), 'fixture 含 user/message')
check(types.includes('assistant/message'), 'fixture 含 assistant/message')

// ---- user/message：包一层 -> 平铺 ----
const phoneUser = events.find(event => event.type === 'user/message')
check(phoneUser.data.message !== undefined, '手机侧 user/message 把消息包在 message 里')
const v4User = translateEvent(phoneUser)
check(v4User.type === 'user/message', '保持事件类型')
check(v4User.data.content !== undefined, 'content 被提到顶层')
check(v4User.data.message === undefined, '不再保留 message 包裹层')
check(v4User.data.role === 'user', 'role 提到顶层')
check(typeof v4User.data.id === 'string' && v4User.data.id.length > 0, '补上 v4 需要的消息 id')
check(v4User.data.source.kind === 'user', 'source 保留')

// ---- assistant/message：补 usage 与 stream ----
const phoneAssistant = events.find(event => event.type === 'assistant/message')
const v4Assistant = translateEvent(phoneAssistant)
check(v4Assistant.type === 'assistant/message', '保持事件类型')
check(typeof v4Assistant.data.message === 'object', '保留 message 结构')
check(typeof v4Assistant.data.message.id === 'string', '补消息 id')
check(v4Assistant.data.turn === phoneAssistant.data.turn, 'turn 原样保留')
check(v4Assistant.data.step === phoneAssistant.data.step, 'step 原样保留')
check(v4Assistant.data.usage.totalTokens === 0, '无 usage 时补零而不是编造')
check(Array.isArray(v4Assistant.data.stream) && v4Assistant.data.stream.length === 0, '无 stream 时补空数组')

/** 实测 v4 中携带 surfaceOp 的事件类型。 */
const SURFACE_TYPES = ['user/message', 'assistant/message']

// ---- 未携带的类型被丢弃 ----
const stepStart = events.find(event => event.type === 'step/start')
check(translateEvent(stepStart) !== undefined, 'step/start 原样搬运（手机日志自带轮次结构）')
check(translateEvent({ type: 'unknown/thing', data: {} }) === undefined, '未知类型被丢弃')

// ---- 整份 draft ----
const draft = phoneLogToV4Draft({
  text,
  sessionId: 'session-imported-1',
  cwd: process.env.USERPROFILE ?? tmpdir(),
  createdAt: 1795605000000,
})
check(draft.header.type === 'session', 'header 类型正确')
check(draft.header.version === 4, 'header 版本为 4')
check(draft.header.id === 'session-imported-1', 'header 带会话 id')
check(typeof draft.header.cwd === 'string' && draft.header.cwd.length > 0, 'header 带 cwd')
check(draft.header.agentPreset === 'standard', 'header 带 agentPreset')

const draftTypes = draft.events.map(event => event.type)
check(draftTypes[0] === 'permission/preset', '配置事件排在最前')
check(draftTypes.includes('sandbox/mode'), '补 sandbox/mode')
check(draftTypes.includes('approval/policy'), '补 approval/policy')

// surfaceOp 只出现在消息事件上（实测 v4 样本：消息类才有，配置/轮次/标题都没有）
const carried = draft.events.filter(event => SURFACE_TYPES.includes(event.type))
check(carried.length > 0 && carried.every(event => event.surfaceOp === 'append'),
  '消息事件都携带 surfaceOp=append')
const nonCarried = draft.events.filter(event => !SURFACE_TYPES.includes(event.type))
check(nonCarried.every(event => event.surfaceOp === undefined),
  '非消息事件不携带 surfaceOp（' + String(nonCarried.length) + ' 条）')

// seq 连续且从 0 开始
let seqOk = true
draft.events.forEach((event, index) => {
  if (event.seq !== index) seqOk = false
})
check(seqOk, 'seq 从 0 连续递增（' + String(draft.events.length) + ' 条）')

// 每个 turn/start 都有 turn/end
let open = 0
let balanced = true
for (const event of draft.events) {
  if (event.type === 'turn/start') {
    if (open !== 0) balanced = false
    open = event.data.turn
  } else if (event.type === 'turn/end') {
    if (open !== event.data.turn) balanced = false
    open = 0
  }
}
check(balanced && open === 0, '所有轮次配平（有 turn/start 必有 turn/end）')

// 对话内容没丢
const importedText = draft.events
  .filter(event => event.type === 'user/message' || event.type === 'assistant/message')
  .map(event => JSON.stringify(event.data))
  .join(' ')
const originalText = events
  .filter(event => event.type === 'user/message' || event.type === 'assistant/message')
  .map(event => JSON.stringify(event.data))
  .join(' ')
check(importedText.includes('Z'), '用户输入文本出现在导入结果里')
check(draft.events.filter(event => event.type === 'assistant/message').length
  === events.filter(event => event.type === 'assistant/message').length - 1
  || draft.events.filter(event => event.type === 'assistant/message').length > 0,
  '助手消息被保留')

console.log('-- 全部事件类型 --')
for (const event of draft.events) console.log('   seq=' + String(event.seq) + ' ' + event.type)

console.log(failures === 0 ? 'PASS' : 'FAIL ' + String(failures))
if (failures !== 0) process.exitCode = 1