/**
 * Phone session log → desktop v4 session draft.
 *
 * The two kernels store the same conversation under different containers and
 * slightly different event bodies. This module does the semantic translation
 * only; the desktop side owns the v4 container (multi-frame zstd append) through
 * `ctx.sessionPersistence`, so nothing here writes files.
 *
 * Observed differences this module reconciles (measured against a live phone
 * kernel capture and a real desktop session):
 *
 * | Aspect | Phone | Desktop v4 |
 * |---|---|---|
 * | Container | plain `.jsonl` | `session.v4.jsonl.zstd`, multi-frame |
 * | Header | none | `{"type":"session","version":4,...}` first line |
 * | `user/message` data | `{message:{role,content}, source}` | `{content, source, role, id}` |
 * | `assistant/message` data | `{turn, step, message}` | adds `usage` and `stream` |
 * | config events | absent | `permission/preset`/`sandbox/mode`/`approval/policy` at seq 0-2 |
 * | `surfaceOp` | absent | `"append"` on message events only |
 * | turn numbering | restarts at 1 each turn | increments across the session |
 *
 * The phone log carries its own `turn/start`/`step/start`/`step/end`/`turn/end`,
 * so this module renumbers only `seq` and normalizes turn numbers rather than
 * inventing a turn structure of its own.
 *
 * @module dsh-lan-bridge/src/convert/phone-to-v4
 */

/** Configuration events a desktop session carries before its first turn. */
const DEFAULT_CONFIG_EVENTS = Object.freeze([
  { type: 'permission/preset', data: { preset: 'workspace-write' } },
  { type: 'sandbox/mode', data: { mode: 'workspace-write' } },
  { type: 'approval/policy', data: { policy: 'ask' } },
])

/** Event types carried across; anything else in the phone log is dropped. */
const CARRIED_TYPES = Object.freeze([
  'user/message',
  'assistant/message',
  'session/title',
  'turn/start',
  'turn/end',
  'step/start',
  'step/end',
])

/**
 * Event types whose v4 body carries `surfaceOp: "append"`.
 *
 * Measured on a real desktop session: only `user/message`, `assistant/message`,
 * and `system/message` carry it. Configuration, turn, step, and title events do
 * not, so adding it there would be a field the reader never expects.
 */
const SURFACE_OP_TYPES = Object.freeze([
  'user/message',
  'assistant/message',
])

/**
 * Parse a phone session log: one JSON event per line.
 * @param text - the `.jsonl` contents.
 * @returns the parsed events, skipping blank and unparsable lines.
 */
export function parsePhoneLog(text) {
  const events = []
  for (const line of text.split('\n')) {
    const trimmed = line.trim()
    if (trimmed.length === 0) continue
    try {
      const parsed = JSON.parse(trimmed)
      if (typeof parsed === 'object' && parsed !== null && typeof parsed.type === 'string') {
        events.push(parsed)
      }
    } catch {
      // A truncated tail after a crash is the only expected parse failure; the
      // rows before it still carry the conversation.
    }
  }
  return events
}

/**
 * Translate one phone event body into v4 semantics.
 * @param event - a phone event.
 * @returns the translated `{type, data}`, or undefined when not carried.
 */
export function translateEvent(event) {
  if (!CARRIED_TYPES.includes(event.type)) return undefined
  const data = event.data ?? {}

  if (event.type === 'user/message') {
    // Phone wraps the message in `message`; v4 flattens it and requires an id.
    const message = data.message ?? {}
    return {
      type: 'user/message',
      data: {
        content: message.content ?? [],
        source: data.source ?? message.source ?? { kind: 'user' },
        role: message.role ?? 'user',
        id: message.id ?? 'imported-user-' + String(event.seq ?? 0),
      },
    }
  }

  if (event.type === 'assistant/message') {
    const message = data.message ?? {}
    return {
      type: 'assistant/message',
      data: {
        turn: data.turn ?? 1,
        step: data.step ?? 1,
        message: {
          ...message,
          id: message.id ?? 'imported-assistant-' + String(event.seq ?? 0),
          role: message.role ?? 'assistant',
          source: message.source ?? { kind: 'model' },
        },
        // v4 always carries usage and stream. An imported turn has no live stream
        // to replay and no measured usage, so both take the neutral value rather
        // than an invented one.
        usage: data.usage ?? {
          inputTokens: 0, outputTokens: 0, cacheReadTokens: 0,
          cacheWriteTokens: 0, totalTokens: 0,
        },
        stream: data.stream ?? [],
      },
    }
  }

  // Turn, step, and title events keep their bodies; only their seq changes.
  return { type: event.type, data: { ...data } }
}

/**
 * Build a desktop v4 session draft from a phone session log.
 * @param options - log text, session id, working directory, creation time.
 * @returns the header plus seq-numbered events, ready for
 *   `sessionPersistence.create(header)` and `handle.append(events)`.
 */
export function phoneLogToV4Draft(options) {
  const { text, sessionId, cwd, createdAt = Date.now(), agentPreset = 'standard' } = options
  const phoneEvents = parsePhoneLog(text)
  const usable = phoneEvents.filter(event => CARRIED_TYPES.includes(event.type))

  const header = {
    type: 'session',
    version: 4,
    id: sessionId,
    createdAt,
    cwd,
    isSeeded: false,
    delegationDepth: 0,
    agentPreset,
  }

  const events = []
  let seq = 0
  // A desktop session opens with its configuration rows; the phone log has none.
  for (const config of DEFAULT_CONFIG_EVENTS) {
    events.push({ type: config.type, seq, time: createdAt + seq, data: config.data })
    seq += 1
  }

  // The phone restarts turn numbering at 1 each turn; v4 counts up across the
  // session, and a transcript that repeats turn 1 renders as one merged turn.
  const turnMap = new Map()
  let nextTurn = 1
  let lastTime = createdAt

  for (const phoneEvent of usable) {
    const translated = translateEvent(phoneEvent)
    if (translated === undefined) continue

    if (typeof phoneEvent.time === 'number') lastTime = phoneEvent.time
    const data = { ...translated.data }
    if (typeof data.turn === 'number') {
      if (!turnMap.has(data.turn)) {
        turnMap.set(data.turn, nextTurn)
        nextTurn += 1
      }
      data.turn = turnMap.get(data.turn)
    }

    const event = { type: translated.type, seq, time: lastTime, data }
    if (SURFACE_OP_TYPES.includes(translated.type)) event.surfaceOp = 'append'
    events.push(event)
    seq += 1
  }

  const dropped = phoneEvents.length - usable.length
  return { header, events, dropped }
}
