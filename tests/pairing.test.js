/**
 * Pairing admission, insert-only peer records, and ticket comparison.
 *
 * Code review 1.9.21, high #2: a LAN host could pair itself with no human
 * involvement, overwrite a paired device's key, or resurrect a revoked row,
 * and the ticket HMAC was compared with a short-circuiting equality.
 */

import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  PairingGate, admitPairing, createPairingCode, pairingCodeMatches, PAIRING_CODE_DIGITS,
} from '../src/pairing.js'
import { upsertPeer, findPeer, revokePeer } from '../src/state.js'
import {
  createTicketSecret, decodeRawPublicKey, encodeRawPublicKey, issueTicket, validateTicket,
} from '../src/identity.js'


import { generateKeyPairSync } from 'node:crypto'

/** A gate with a controllable clock. */
function makeGate(options = {}) {
  let clock = 1_000_000
  const gate = new PairingGate({ now: () => clock, ...options })
  return { gate, advance: ms => { clock += ms }, now: () => clock }
}

test('pairing is closed until a window is opened deliberately', () => {
  const { gate } = makeGate()
  assert.equal(gate.isOpen(), false)
  assert.equal(gate.admit({ ip: '192.168.1.50' }), 'pairing-disabled')
})

test('an open window expires on its own', () => {
  const { gate, advance } = makeGate({ windowMs: 5 * 60_000 })
  gate.openWindow()
  assert.equal(gate.isOpen(), true)
  advance(5 * 60_000 + 1)
  assert.equal(gate.isOpen(), false)
  assert.equal(gate.admit({ ip: '192.168.1.50' }), 'pairing-disabled')
})

test('a requested window is clamped to the ceiling', () => {
  const { gate, advance } = makeGate({ windowMs: 60_000 })
  const until = gate.openWindow({ durationMs: 24 * 60 * 60_000 })
  assert.equal(until, gate.now() + 60_000, 'a day-long request collapses to the ceiling')
  advance(60_001)
  assert.equal(gate.isOpen(), false)
})

test('a negative duration opens nothing', () => {
  const { gate } = makeGate()
  gate.openWindow({ durationMs: -5000 })
  assert.equal(gate.admit({ ip: '10.0.0.1' }), 'pairing-disabled')
})

test('one address is throttled after repeated failures, another is not', () => {
  const { gate } = makeGate({ maxAttemptsPerIp: 3 })
  gate.openWindow({ code: '123456' })
  for (let i = 0; i < 3; i += 1) gate.recordFailure('192.168.1.9')
  assert.equal(gate.admit({ ip: '192.168.1.9', code: '123456' }), 'pairing-limited')
  assert.equal(gate.admit({ ip: '192.168.1.10', code: '123456' }), undefined)
})

test('throttling decays, and a success refills the budget', () => {
  const { gate, advance } = makeGate({ maxAttemptsPerIp: 2, attemptDecayMs: 60_000 })
  gate.openWindow({ code: '123456' })
  gate.recordFailure('192.168.1.9')
  gate.recordFailure('192.168.1.9')
  assert.equal(gate.admit({ ip: '192.168.1.9', code: '123456' }), 'pairing-limited')
  advance(60_001)
  assert.equal(gate.admit({ ip: '192.168.1.9', code: '123456' }), undefined, 'decayed')

  // 'admit' only decides; the budget is refunded by 'recordSuccess' on a real
  // pairing, so one malformed attempt that merely passed 'admit' still counts.
  gate.recordFailure('192.168.1.11')
  assert.equal(gate.admit({ ip: '192.168.1.11', code: '123456' }), undefined, 'admit lets it through')
  assert.equal(gate.remainingAttempts('192.168.1.11'), 1, 'the failure still counts')
  gate.recordSuccess('192.168.1.11')
  assert.equal(gate.remainingAttempts('192.168.1.11'), 2, 'a success refunds it')
})

test('a window code is enforced when one was set', () => {
  const { gate } = makeGate()
  gate.openWindow({ code: '123456' })
  assert.equal(gate.admit({ ip: '10.0.0.7', code: '000000' }), 'pairing-code-invalid')
  assert.equal(gate.admit({ ip: '10.0.0.7', code: '123456' }), undefined)
})

test('a closed window never charges an address', () => {
  const { gate } = makeGate({ maxAttemptsPerIp: 1 })
  assert.equal(gate.admit({ ip: '10.0.0.8' }), 'pairing-disabled')
  assert.equal(gate.remainingAttempts('10.0.0.8'), 1, 'refused while closed costs nothing')
})

test('a new device is recorded once', () => {
  const store = { peers: [] }
  const entry = { deviceId: 'phone-a', pubKey: 'PK', name: 'A', pairedAt: 1, revoked: true }
  assert.equal(upsertPeer(store, entry), 'added')
  assert.equal(store.peers.length, 1)
  // A fresh row is never born revoked, even if the caller asked for it.
  assert.equal(findPeer(store, 'phone-a').revoked, false)
})

test('an existing deviceId cannot be re-paired (no key overwrite)', () => {
  const store = { peers: [] }
  upsertPeer(store, { deviceId: 'phone-a', pubKey: 'ORIGINAL', name: 'A', pairedAt: 1 })
  const attacker = { deviceId: 'phone-a', pubKey: 'ATTACKER', name: 'A', pairedAt: 2 }
  assert.equal(upsertPeer(store, attacker), 'already-paired')
  assert.equal(store.peers.length, 1)
  assert.equal(findPeer(store, 'phone-a').pubKey, 'ORIGINAL', 'the paired key survives')
})

test('a revoked device stays revoked and cannot be brought back by pairing', () => {
  const store = { peers: [] }
  upsertPeer(store, { deviceId: 'phone-b', pubKey: 'PK', name: 'B', pairedAt: 1 })
  assert.equal(revokePeer(store, 'phone-b'), true)
  assert.equal(findPeer(store, 'phone-b').revoked, true)
  assert.equal(upsertPeer(store, { deviceId: 'phone-b', pubKey: 'PK2', name: 'B', pairedAt: 9 }),
    'already-paired')
  assert.equal(findPeer(store, 'phone-b').revoked, true, 'revocation is permanent')
})

test('a valid ticket is accepted and a tampered one is not', () => {
  const secret = createTicketSecret()
  const issuedAt = 1_000_000
  const ticket = issueTicket(secret, 'phone-a', issuedAt)
  assert.equal(validateTicket(secret, ticket, 'phone-a', issuedAt + 1000, 15 * 60_000), true)

  const tampered = ticket.slice(0, -1) + (ticket.endsWith('0') ? '1' : '0')
  assert.equal(validateTicket(secret, tampered, 'phone-a', issuedAt + 1000, 15 * 60_000), false)

  assert.equal(validateTicket(secret, ticket, 'phone-b', issuedAt + 1000, 15 * 60_000), false,
    'a ticket is bound to its device')
  assert.equal(validateTicket(secret, ticket, 'phone-a', issuedAt + 16 * 60_000, 15 * 60_000), false,
    'an expired ticket is refused')
})

test('tickets of a different length are rejected without throwing', () => {
  const secret = createTicketSecret()
  const issuedAt = 1_000_000
  const ticket = issueTicket(secret, 'phone-a', issuedAt)
  // timingSafeEqual throws on a length mismatch; validateTicket compares lengths
  // first precisely so a short/long candidate is a plain "no".
  assert.equal(validateTicket(secret, ticket + 'x', 'phone-a', issuedAt + 1, 15 * 60_000), false)
  assert.equal(validateTicket(secret, ticket.slice(0, -1), 'phone-a', issuedAt + 1, 15 * 60_000), false)
  assert.equal(validateTicket(secret, '', 'phone-a', issuedAt + 1, 15 * 60_000), false)
})

// ---------------------------------------------------------------- decision level

/** A real raw ed25519 public key in base64, accepted by decodeRawPublicKey. */
function goodPubKey() {
  const pair = generateKeyPairSync('ed25519')
  return encodeRawPublicKey(pair.publicKey)
}

test('decision: pairing is refused outright while the window is closed', () => {
  const { gate } = makeGate()
  const peers = { peers: [] }
  const verdict = admitPairing({ gate, ip: '192.168.1.20',
    body: { deviceId: 'phone-c', pubKey: goodPubKey() }, peers, decodeRawPublicKey })
  assert.equal(verdict.ok, false)
  assert.equal(verdict.status, 403)
  assert.equal(verdict.error, 'pairing-disabled')
  assert.equal(peers.peers.length, 0, 'a refused attempt records nothing')
})

test('decision: a valid attempt inside an open window pairs exactly one device', () => {
  const { gate } = makeGate()
  gate.openWindow()
  const peers = { peers: [] }
  const verdict = admitPairing({ gate, ip: '192.168.1.20',
    body: { deviceId: 'phone-c', pubKey: goodPubKey(), name: 'C', code: gate.currentCode() },
    peers, decodeRawPublicKey })
  assert.equal(verdict.ok, true)
  assert.equal(verdict.status, 200)
  assert.equal(peers.peers.length, 1)
  assert.equal(peers.peers[0].revoked, false)
})

test('decision: re-pairing a known deviceId answers 409 and keeps the original key', () => {
  const { gate } = makeGate()
  gate.openWindow()
  const original = goodPubKey()
  const peers = { peers: [{ deviceId: 'phone-d', pubKey: original, name: 'D', pairedAt: 1 }] }
  const verdict = admitPairing({ gate, ip: '192.168.1.20',
    body: { deviceId: 'phone-d', pubKey: goodPubKey(), code: gate.currentCode() },
    peers, decodeRawPublicKey })
  assert.equal(verdict.status, 409)
  assert.equal(verdict.error, 'already-paired')
  assert.equal(peers.peers[0].pubKey, original, 'the paired key is untouched')
})

test('decision: repeated bad attempts from one address end at 429', () => {
  const { gate } = makeGate({ maxAttemptsPerIp: 2 })
  gate.openWindow()
  const peers = { peers: [] }
  for (let i = 0; i < 2; i += 1) {
    const verdict = admitPairing({ gate, ip: '192.168.1.20',
      body: { deviceId: 'phone-e', pubKey: 'not-a-key', code: gate.currentCode() },
      peers, decodeRawPublicKey })
    assert.equal(verdict.status, 400)
  }
  const blocked = admitPairing({ gate, ip: '192.168.1.20',
    body: { deviceId: 'phone-e', pubKey: goodPubKey(), code: gate.currentCode() },
    peers, decodeRawPublicKey })
  assert.equal(blocked.status, 429)
  assert.equal(blocked.error, 'pairing-limited')
  assert.equal(peers.peers.length, 0)
})

test('decision: a garbage body still costs budget', () => {
  const { gate } = makeGate({ maxAttemptsPerIp: 2 })
  gate.openWindow()
  const peers = { peers: [] }
  admitPairing({ gate, ip: '10.0.0.3', body: undefined, peers, decodeRawPublicKey })
  admitPairing({ gate, ip: '10.0.0.3', body: { deviceId: '', pubKey: 'x' }, peers, decodeRawPublicKey })
  const third = admitPairing({ gate, ip: '10.0.0.3',
    body: { deviceId: 'phone-f', pubKey: goodPubKey(), code: gate.currentCode() },
    peers, decodeRawPublicKey })
  assert.equal(third.error, 'pairing-limited')
})
// ---- one-time six-digit code (code review 1.9.21 high #2, closed end to end) ----

test('code: a window always carries a six-digit code, and a new window mints a new one', () => {
  // Deterministic integer source: index 7 then 7 again (same call, distinct windows).
  const { gate } = makeGate({ randomInt: () => 7 })
  gate.openWindow()
  assert.equal(gate.currentCode(), '000007')
  assert.equal(gate.currentCode().length, PAIRING_CODE_DIGITS)
  gate.closeWindow()
  assert.equal(gate.currentCode(), undefined, 'a closed window has no code to show')
  gate.openWindow()
  assert.match(gate.currentCode(), /^[0-9]{6}$/)
})

test('code: createPairingCode keeps leading zeros and exact length', () => {
  assert.equal(createPairingCode(() => 0), '000000')
  assert.equal(createPairingCode(() => 999999), '999999')
  assert.equal(createPairingCode(() => 1_000_000), '000000', 'out-of-range is folded, not truncated')
  const real = createPairingCode()
  assert.match(real, /^[0-9]{6}$/, 'default source is real randomness, still six digits')
})

test('code: comparison is exact and length-safe', () => {
  assert.equal(pairingCodeMatches('123456', '123456'), true)
  assert.equal(pairingCodeMatches('123457', '123456'), false)
  assert.equal(pairingCodeMatches('12345', '123456'), false)
  assert.equal(pairingCodeMatches(undefined, '123456'), false)
  assert.equal(pairingCodeMatches('123456', undefined), false)
})

test('code: a wrong or missing code is refused and charged to the address', () => {
  const { gate } = makeGate({ maxAttemptsPerIp: 3 })
  gate.openWindow()
  assert.equal(gate.admit({ ip: '10.1.0.1' }), 'pairing-code-invalid', 'no code at all')
  assert.equal(gate.admit({ ip: '10.1.0.1', code: '000000' }), 'pairing-code-invalid')
  assert.equal(gate.admit({ ip: '10.1.0.1', code: gate.currentCode() }), undefined, 'the real code passes')
})

test('code: guessing from one address is throttled long before 10^6', () => {
  const { gate } = makeGate({ maxAttemptsPerIp: 5 })
  gate.openWindow()
  for (let attempt = 0; attempt < 5; attempt += 1) {
    assert.equal(gate.admit({ ip: '10.1.0.9', code: String(attempt).padStart(6, '0') }),
      'pairing-code-invalid')
  }
  assert.equal(gate.admit({ ip: '10.1.0.9', code: gate.currentCode() }), 'pairing-limited')
  assert.equal(gate.admit({ ip: '10.1.0.10', code: gate.currentCode() }), undefined,
    'another address is untouched')
})

test('code: the code dies with the window (expiry, not just close)', () => {
  const { gate, advance } = makeGate({ windowMs: 60_000 })
  gate.openWindow()
  const code = gate.currentCode()
  advance(60_001)
  assert.equal(gate.currentCode(), undefined, 'expired window shows no code')
  assert.equal(gate.admit({ ip: '10.2.0.1', code }), 'pairing-disabled',
    'the old code is worthless once the window expired')
})

test('code: one successful pairing consumes it (single use)', () => {
  const { gate } = makeGate()
  gate.openWindow()
  const code = gate.currentCode()
  const peers = { peers: [] }
  const first = admitPairing({ gate, ip: '10.3.0.1',
    body: { deviceId: 'phone-g', pubKey: goodPubKey(), code }, peers, decodeRawPublicKey })
  assert.equal(first.status, 200)
  // A second host replaying the same code right after gets nothing.
  const replay = admitPairing({ gate, ip: '10.3.0.2',
    body: { deviceId: 'phone-h', pubKey: goodPubKey(), code }, peers, decodeRawPublicKey })
  assert.equal(replay.status, 403)
  assert.equal(replay.error, 'pairing-disabled', 'the window was consumed by the first pairing')
  assert.equal(peers.peers.length, 1, 'only the first device was recorded')
})

test('code: end to end — wrong code pairs nobody, right code pairs once', () => {
  const { gate } = makeGate()
  gate.openWindow()
  const peers = { peers: [] }
  const wrong = admitPairing({ gate, ip: '10.4.0.1',
    body: { deviceId: 'phone-i', pubKey: goodPubKey(), code: '999999' },
    peers, decodeRawPublicKey })
  assert.equal(wrong.status, 429, 'code refusals surface as 429 (pairing-code-invalid)')
  assert.equal(wrong.error, 'pairing-code-invalid')
  assert.equal(peers.peers.length, 0)
  const right = admitPairing({ gate, ip: '10.4.0.1',
    body: { deviceId: 'phone-i', pubKey: goodPubKey(), code: gate.currentCode() },
    peers, decodeRawPublicKey })
  assert.equal(right.status, 200)
  assert.equal(peers.peers.length, 1)
})