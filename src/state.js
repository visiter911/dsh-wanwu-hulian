/**
 * Appliance state for the LAN bridge: the paired-device store, the pending nonce
 * table, and the policy file reader.
 *
 * Files live under `<DSH home>/lan-bridge/`. Pairing and revocation are the only
 * writes; a revoked device keeps its row so a later attempt reports "revoked"
 * rather than "unknown-device", which tells the operator what actually happened.
 *
 * @module dsh-lan-bridge/src/state
 */

import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { createNonce } from './identity.js'

/** Directory name under the DSH home. */
export const STATE_DIR = 'lan-bridge'

/**
 * @param home - the DSH home directory.
 * @returns absolute paths of the bridge's own files.
 */
export function statePaths(home) {
  const dir = join(home, STATE_DIR)
  return {
    dir,
    peers: join(dir, 'peers.json'),
    policy: join(dir, 'policy.json'),
    identity: join(dir, 'host-key.json'),
  }
}

/**
 * Read `peers.json`.
 * @param path - absolute file path.
 * @returns parsed peers, or an empty store when the file is absent.
 * @throws when the file exists but is not valid JSON: silently starting over
 *   would drop every pairing, and the operator must see that.
 */
export async function readPeers(path) {
  const text = await readTextIfPresent(path)
  if (text === undefined) return { peers: [] }
  const parsed = parseJson(text, path)
  if (!Array.isArray(parsed.peers)) {
    throw new Error('lan-bridge: ' + path + ' has no peers array')
  }
  return parsed
}

/**
 * Write `peers.json` through a temporary file and a rename, so a crash mid-write
 * cannot leave a half-recorded pairing the Host would then trust.
 * @param path - absolute file path.
 * @param store - the complete store to persist.
 */
export async function writePeers(path, store) {
  // The directory is created here rather than left to the startup effect: a
  // pairing request can arrive before that effect has run, and a failed pairing
  // write is the one failure a user cannot work around.
  await mkdir(dirname(path), { recursive: true })
  const temporary = path + '.tmp'
  await writeFile(temporary, JSON.stringify(store, null, 2) + '\n', 'utf8')
  await rename(temporary, path)
}

/**
 * @param path - absolute file path.
 * @returns the parsed policy file, or undefined when absent.
 * @throws when the file exists but is not valid JSON.
 */
export async function readPolicy(path) {
  const text = await readTextIfPresent(path)
  if (text === undefined) return undefined
  return parseJson(text, path)
}

/**
 * Ensure the state directory exists.
 * @param dir - absolute directory path.
 */
export async function ensureStateDir(dir) {
  await mkdir(dir, { recursive: true })
}

/**
 * Find one paired device.
 * @param store - the parsed store.
 * @param deviceId - identity to find.
 * @returns the row, or undefined.
 */
export function findPeer(store, deviceId) {
  return store.peers.find(peer => peer.deviceId === deviceId)
}

/**
 * Record one pairing, never replacing an existing device identity.
 *
 * Why this is not an upsert any more (code review 1.9.21, high #2): the old
 * version wrote a whole new row at the same 'deviceId' with 'revoked: false'.
 * Two attacks followed from that: a LAN host could overwrite a *paired* device's
 * public key and later authenticate as it (the phone's nonce signature is the
 * only thing checked), and a revoked device could simply pair again to resurrect
 * itself. Identity is now insert-only; revocation is permanent.
 *
 * @param store - the parsed store, mutated in place.
 * @param entry - the pairing to record; 'revoked' is forced off for a new row.
 * @returns 'added' when a new row was written, 'already-paired' when that
 *   'deviceId' is known already (including revoked rows), so callers refuse.
 */
export function upsertPeer(store, entry) {
  const at = store.peers.findIndex(peer => peer.deviceId === entry.deviceId)
  if (at !== -1) return 'already-paired'
  store.peers.push({ ...entry, revoked: false })
  return 'added'
}

/**
 * Mark one device revoked without deleting its row, so a later attempt reports
 * `revoked` rather than `unknown-device`.
 * @param store - the parsed store, mutated in place.
 * @param deviceId - identity to revoke.
 * @returns whether a row changed.
 */
export function revokePeer(store, deviceId) {
  const row = findPeer(store, deviceId)
  if (row === undefined) return false
  row.revoked = true
  return true
}

/**
 * Pending nonces, one per device, consumed on first check.
 *
 * Memory only: a nonce that outlived a restart would be replayable, so there is
 * nothing worth persisting.
 */
export class NonceTable {
  #entries = new Map()

  /**
   * @param deviceId - the device asking.
   * @param now - epoch milliseconds.
   * @param ttlMs - accepted age in milliseconds.
   * @returns the issued nonce and its expiry.
   */
  issue(deviceId, now, ttlMs) {
    const entry = { value: createNonce(), expiresAt: now + ttlMs }
    this.#entries.set(deviceId, entry)
    return entry
  }

  /**
   * Consume one nonce: a second use of the same value must fail.
   * @param deviceId - the device answering.
   * @param value - nonce it echoed.
   * @param now - epoch milliseconds.
   * @returns the pending nonce when it matches and is fresh, else undefined.
   */
  consume(deviceId, value, now) {
    const pending = this.#entries.get(deviceId)
    if (pending === undefined) return undefined
    this.#entries.delete(deviceId)
    if (pending.expiresAt < now) return undefined
    if (pending.value !== value) return undefined
    return pending
  }

  /** @param deviceId - the device to forget. */
  clear(deviceId) {
    this.#entries.delete(deviceId)
  }
}

/** @returns file text, or undefined when the file does not exist. */
async function readTextIfPresent(path) {
  try {
    return await readFile(path, 'utf8')
  } catch (error) {
    if (error.code === 'ENOENT') return undefined
    throw error
  }
}

/** @returns parsed JSON, rethrowing as a named operator-facing error. */
function parseJson(text, path) {
  try {
    return JSON.parse(text)
  } catch (error) {
    throw new Error('lan-bridge: ' + path + ' is not valid JSON: ' + error.message)
  }
}
