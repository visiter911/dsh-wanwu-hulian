/**
 * Pairing admission control: the deliberate-open window, the one-time code, and
 * per-IP throttling.
 *
 * Why this exists (code review 1.9.21, high #2): '/bridge/pair' used to accept any
 * LAN host that could generate an ed25519 key. A paired device then reaches the
 * default-allow Remote surface ('fs/readFile', 'session/prompt', 'commands/execute',
 * '/bridge/import'). Nothing in that flow made a human on the desktop agree.
 *
 * Now every open window also carries a one-time six-digit code, shown on the
 * desktop, that the device must echo in the pair body ('code'). The code is
 * single use: the first successful pairing closes the window, so a code observed
 * on the desktop cannot enrol a second host. Failures (wrong code, malformed
 * body, bad key, re-pair of a known id) are charged per source address, so
 * guessing the code inside a <= 5 minute window costs 5 attempts.
 *
 * The phone sends the code through its own UI (Settings -> Bridge -> 'pairing
 * code' field, kernel 'bridge/pair' args.code); nothing is trusted from the
 * network beyond that echo.
 */

import { randomInt as cryptoRandomInt } from 'node:crypto'

import { upsertPeer } from './state.js'

/** Default source of integers in [0, max): Node's crypto randomInt. */
const randomIntFromCrypto = max => cryptoRandomInt(0, max)

/** How long one deliberate-open window lasts, in milliseconds. */
export const DEFAULT_PAIRING_WINDOW_MS = 5 * 60_000

/**
 * Digits in the one-time pairing code shown on the desktop.
 *
 * Six digits: a human types it once from a desktop screen onto a phone. The code
 * only ever guards a short open window, and failures are charged per source
 * address (see PairingGate), so six digits is enough entropy against guessing —
 * 5 failures per address inside a <= 5 minute window.
 */
export const PAIRING_CODE_DIGITS = 6

/** Failed attempts allowed from one source address inside a window. */
export const DEFAULT_MAX_ATTEMPTS_PER_IP = 5

/** How long a source address stays throttled after it exhausts its attempts. */
export const DEFAULT_ATTEMPT_DECAY_MS = 10 * 60_000


/**
 * Mint a one-time six-digit pairing code.
 *
 * @param randomInt - injectable integer source; defaults to crypto.randomInt below.
 * @returns a string of exactly PAIRING_CODE_DIGITS decimal digits (leading zeros kept).
 */
export function createPairingCode(randomInt) {
  const total = 10 ** PAIRING_CODE_DIGITS
  const pick = randomInt ?? (max => randomIntFromCrypto(max))
  let value = Number(pick(total))
  if (!Number.isInteger(value) || value < 0) value = 0
  value %= total
  return String(value).padStart(PAIRING_CODE_DIGITS, '0')
}

/**
 * Constant-time-ish comparison for equal-length digit codes.
 *
 * @param presented - what the device sent.
 * @param expected - the window's code.
 * @returns whether they match exactly.
 */
export function pairingCodeMatches(presented, expected) {
  if (typeof presented !== 'string' || typeof expected !== 'string') return false
  if (presented.length !== expected.length) return false
  let diff = 0
  for (let index = 0; index < expected.length; index += 1) {
    diff |= presented.charCodeAt(index) ^ expected.charCodeAt(index)
  }
  return diff === 0
}

/**
 * Validate and admit one pairing attempt, without touching HTTP.
 *
 * Kept here rather than in index.js so the suite can drive the whole decision
 * (window, throttle, key shape, insert-only) without loading the Host modules
 * that the route file depends on. The route handler only turns this verdict into
 * an HTTP status: never the other way round, so there is one place that decides.
 *
 * @param options - the attempt.
 * @param options.gate - the PairingGate in force.
 * @param options.ip - source address.
 * @param options.body - parsed JSON body, or undefined when it did not parse.
 * @param options.peers - the peer store (mutated only on success).
 * @param options.decodeRawPublicKey - validator for the offered public key.
 * @returns the verdict; 'ok' carries the newly recorded entry.
 */
export function admitPairing({ gate, ip, body, peers, decodeRawPublicKey }) {
  const refusal = gate.admit({ ip, code: body?.code })
  if (refusal !== undefined) return { ok: false, status: refusal === 'pairing-disabled' ? 403 : 429, error: refusal }
  if (body === undefined || typeof body.deviceId !== 'string' || body.deviceId.length === 0
    || typeof body.pubKey !== 'string') {
    // A body that did not parse is an attempt like any other: charging it keeps
    // "send garbage cheaply" from being a free way to probe the reachable window.
    gate.recordFailure(ip)
    return { ok: false, status: 400, error: 'bad-request' }
  }
  if (decodeRawPublicKey(body.pubKey) === undefined) {
    gate.recordFailure(ip)
    return { ok: false, status: 400, error: 'invalid-pubkey' }
  }
  const entry = {
    deviceId: body.deviceId,
    pubKey: body.pubKey,
    name: typeof body.name === 'string' ? body.name : body.deviceId,
    pairedAt: gate.now(),
  }
  // Insert-only: a known deviceId (paired or revoked) is refused outright, so a
  // LAN host can neither overwrite a paired device's key nor resurrect a revoked
  // one by pairing again.
  if (upsertPeer(peers, entry) !== 'added') {
    // A refused re-pair is a failed attempt for its address too: flooding known
    // ids must not be a cheaper channel than flooding unknown ones.
    gate.recordFailure(ip)
    return { ok: false, status: 409, error: 'already-paired' }
  }
  gate.recordSuccess(ip)
  return { ok: true, status: 200, entry }
}

/**
 * Why a pairing request was refused. Any value other than 'undefined' means
 * "do not pair": callers must not extend the set of trusted devices.
 * @typedef {'pairing-disabled'|'pairing-limited'|'pairing-code-invalid'} PairingRefusal
 */

/**
 * Deliberate-open windows plus per-address attempt accounting.
 *
 * One instance belongs to one bridge listener. It holds no timers of its own
 * (windows expire by comparison against the injected clock), so disposal is just
 * dropping the object.
 */
export class PairingGate {
  /**
   * @param options - injection points for tests and the Host.
   * @param options.now - clock in milliseconds.
   * @param options.windowMs - ceiling for one open window.
   * @param options.maxAttemptsPerIp - failed attempts allowed per address per window.
   * @param options.attemptDecayMs - how long an exhausted address stays throttled.
   */
  constructor({ now = () => Date.now(), windowMs = DEFAULT_PAIRING_WINDOW_MS,
    maxAttemptsPerIp = DEFAULT_MAX_ATTEMPTS_PER_IP,
    attemptDecayMs = DEFAULT_ATTEMPT_DECAY_MS, randomInt } = {}) {
    this.now = now
    this.windowMs = windowMs
    this.maxAttemptsPerIp = maxAttemptsPerIp
    this.attemptDecayMs = attemptDecayMs
    this.randomInt = randomInt
    /** Absolute time the current window closes; 0 means no window. */
    this.openUntil = 0
    /** The one-time code the open window demands; always set while open. */
    this.requiredCode = undefined
    /** Source address -> failure budget row. */
    this.attempts = new Map()
  }

  /**
   * Open a window during which pairing requests are considered deliberate.
   *
   * Every window carries **one** freshly minted code, so the desktop surface can
   * always show the current code and a device has exactly one secret to type.
   *
   * @param options - the window to open.
   * @param options.durationMs - requested span, clamped to the ceiling.
   * @param options.code - override code (tests / an out-of-band token); when
   *   absent a six-digit code is minted.
   * @returns when the window closes, in milliseconds.
   */
  openWindow({ durationMs = this.windowMs, code } = {}) {
    // Clamp both directions: a negative span is a mistake, and "open for a day"
    // must not be reachable by passing a big number.
    const span = Math.min(Math.max(Number(durationMs) || 0, 0), this.windowMs)
    this.openUntil = this.now() + span
    const given = typeof code === 'string' && code.length > 0 ? code : undefined
    this.requiredCode = span > 0 ? (given ?? createPairingCode(this.randomInt)) : undefined
    return this.openUntil
  }

  /**
   * The code the current window demands, or undefined when no window is open.
   *
   * Expired windows report nothing: the code dies with the window.
   * @returns the live code, for the desktop surface to display.
   */
  currentCode() {
    return this.isOpen() ? this.requiredCode : undefined
  }

  /** Close an open window immediately. */
  closeWindow() {
    this.openUntil = 0
    this.requiredCode = undefined
  }

  /** @returns whether a deliberate-open window is in effect right now. */
  isOpen() {
    return this.now() < this.openUntil
  }

  /**
   * Attempt budget left for one source address.
   * @param ip - source address as reported by the transport.
   * @returns remaining attempts; 0 means throttled.
   */
  remainingAttempts(ip) {
    const row = this.attempts.get(ip)
    if (row === undefined || this.now() >= row.resetAt) return this.maxAttemptsPerIp
    return Math.max(0, this.maxAttemptsPerIp - row.count)
  }

  /**
   * Decide whether a pairing request may proceed, counting this attempt.
   *
   * Order matters: the window is checked before the budget, so a closed bridge
   * never charges an address for a request it would refuse anyway.
   *
   * @param options - the incoming attempt.
   * @param options.ip - source address.
   * @param options.code - the code the device presented, when the window demands one.
   * @returns the refusal reason, or undefined when the attempt may proceed.
   */
  admit({ ip, code }) {
    if (!this.isOpen()) return 'pairing-disabled'
    const row = this.attempts.get(ip)
    if (row !== undefined && this.now() < row.resetAt
      && row.count >= this.maxAttemptsPerIp) return 'pairing-limited'
    // Every open window has a code, so a missing/incorrect echo is a failure and
    // costs the address one attempt (guessing is throttled, not free).
    if (!pairingCodeMatches(code, this.requiredCode)) {
      this.recordFailure(ip)
      return 'pairing-code-invalid'
    }
    // Do NOT clear the budget here: 'admit' only decides, and the caller may still
    // reject this attempt for a malformed body or key. The budget is refunded on
    // success by 'recordSuccess'.
    return undefined
  }

  /**
   * Refund an address's failure budget after a successful pairing.
   *
   * Kept separate from 'admit' so a human pairing two phones in a row does not
   * trip the throttle built for guessing, while a malformed attempt that only
   * passed 'admit' still costs budget.
   *
   * @param ip - source address.
   */
  recordSuccess(ip) {
    this.attempts.delete(ip)
    // Single use: one successful pairing consumes the code by closing the window.
    this.closeWindow()
  }

  /**
   * Charge one failed attempt to a source address.
   * @param ip - source address.
   */
  recordFailure(ip) {
    const now = this.now()
    const row = this.attempts.get(ip)
    if (row === undefined || now >= row.resetAt) {
      this.attempts.set(ip, { count: 1, resetAt: now + this.attemptDecayMs })
      return
    }
    row.count += 1
  }
}
