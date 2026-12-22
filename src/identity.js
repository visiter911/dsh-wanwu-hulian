/**
 * Device identity for the LAN bridge: ed25519 key pairs, nonce signatures, and
 * stateless tickets.
 *
 * Why ed25519 rather than the GUI's launch token: that token authenticates one
 * browser to one process, carries no device identity, cannot be revoked per
 * device, and its leak is a whole-machine takeover.
 *
 * @module dsh-lan-bridge/src/identity
 */

import {
  createHmac, createPublicKey, generateKeyPairSync, randomBytes, sign, timingSafeEqual, verify,
} from 'node:crypto'

/** SPKI DER prefix for an ed25519 public key: the last 32 bytes are the raw key. */
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')

/**
 * Raw 32-byte ed25519 public key as base64, without the SPKI wrapper, so a
 * pairing code stays short enough to compare by eye.
 * @param publicKey - a Node ed25519 KeyObject.
 * @returns standard base64 of the raw key bytes.
 */
export function encodeRawPublicKey(publicKey) {
  const spki = publicKey.export({ type: 'spki', format: 'der' })
  if (spki.length !== ED25519_SPKI_PREFIX.length + 32) {
    throw new Error('identity: public key is not a raw ed25519 SPKI')
  }
  return Buffer.from(spki.subarray(spki.length - 32)).toString('base64')
}

/**
 * @param base64 - raw public key bytes as produced by {@link encodeRawPublicKey}.
 * @returns the KeyObject, or undefined when the text is not exactly 32 decodable bytes.
 */
export function decodeRawPublicKey(base64) {
  if (typeof base64 !== 'string') return undefined
  const bytes = Buffer.from(base64, 'base64')
  if (bytes.length !== 32) return undefined
  if (bytes.toString('base64') !== base64) return undefined
  try {
    return createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, bytes]),
      format: 'der',
      type: 'spki',
    })
  } catch {
    return undefined
  }
}

/**
 * Generate a fresh device key pair.
 * @returns raw-base64 public key text and the KeyObject private key.
 */
export function generateDeviceKeyPair() {
  const pair = generateKeyPairSync('ed25519')
  return {
    publicKeyText: encodeRawPublicKey(pair.publicKey),
    privateKey: pair.privateKey,
  }
}

/**
 * Sign a Host nonce with a device private key.
 * @param nonce - base64 nonce as issued.
 * @param privateKey - the device's ed25519 KeyObject.
 * @returns base64 signature over the nonce bytes.
 */
export function signNonce(nonce, privateKey) {
  return sign(null, Buffer.from(nonce, 'base64'), privateKey).toString('base64')
}

/**
 * Verify a device's answer to a Host nonce.
 * @param nonce - base64 nonce the Host issued.
 * @param signature - base64 signature the device returned.
 * @param publicKeyText - the paired device's raw public key.
 * @returns whether the signature covers exactly this nonce under that key.
 */
export function verifyNonceSignature(nonce, signature, publicKeyText) {
  const key = decodeRawPublicKey(publicKeyText)
  if (key === undefined) return false
  const sig = Buffer.from(String(signature), 'base64')
  if (sig.length !== 64) return false
  try {
    return verify(null, Buffer.from(nonce, 'base64'), key, sig)
  } catch {
    return false
  }
}

/** @returns a base64 32-byte nonce. */
export function createNonce() {
  return randomBytes(32).toString('base64')
}

/**
 * Deterministic ticket: HMAC over the device id and issue time. Validation needs
 * no server-side table, so a Host restart cannot resurrect old tickets.
 * @param secret - process-local buffer.
 * @param deviceId - the paired device identity.
 * @param issuedAt - epoch milliseconds.
 * @returns opaque ticket text.
 */
export function issueTicket(secret, deviceId, issuedAt) {
  const mac = createHmac('sha256', secret)
    .update(deviceId)
    .update('\u0000')
    .update(String(issuedAt))
    .digest('base64url')
  return String(issuedAt) + '.' + mac
}

/**
 * @param secret - the buffer used to issue.
 * @param ticket - text from {@link issueTicket}.
 * @param deviceId - device claiming the ticket.
 * @param now - epoch milliseconds.
 * @param ttlMs - accepted age in milliseconds.
 * @returns whether the ticket is authentic, fresh, and issued for this device.
 */
export function validateTicket(secret, ticket, deviceId, now, ttlMs) {
  if (typeof ticket !== 'string') return false
  const dot = ticket.indexOf('.')
  if (dot <= 0) return false
  const issuedAt = Number(ticket.slice(0, dot))
  if (!Number.isSafeInteger(issuedAt)) return false
  if (issuedAt > now + 5000) return false
  if (now - issuedAt > ttlMs) return false
  const expected = issueTicket(secret, deviceId, issuedAt)
  // Constant-time compare of the HMAC (code review 1.9.21, high #2). Buffer.equals
  // short-circuits on the first differing byte, which leaks how much of a guessed
  // ticket matched. Lengths are compared first because timingSafeEqual throws on
  // a length mismatch, and the length is not secret (it is fixed by the format).
  const expectedBytes = Buffer.from(expected)
  const ticketBytes = Buffer.from(ticket)
  if (expectedBytes.length !== ticketBytes.length) return false
  return timingSafeEqual(expectedBytes, ticketBytes)
}

/** @returns a fresh 32-byte ticket secret. */
export function createTicketSecret() {
  return randomBytes(32)
}
