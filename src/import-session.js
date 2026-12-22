/**
 * Desktop-side session import: take a phone session log and materialize it as a
 * native desktop session through `ctx.sessionPersistence`.
 *
 * Why this lives beside the converter rather than in the plugin: the converter
 * is pure and the persistence call is one orchestrated sequence. Keeping the
 * sequence here lets the verification suite drive it without a full Host boot,
 * and keeps the plugin's `apply` free of import policy.
 *
 * @module dsh-lan-bridge/src/import-session
 */

import { phoneLogToV4Draft } from './convert/phone-to-v4.js'

/**
 * Import one phone session into the desktop store.
 *
 * The imported session takes a fresh id: reusing the phone's id would collide
 * with any earlier import of the same conversation, and `create` refuses an
 * occupied id (SessionAlreadyExistsError).
 *
 * @param persistence - the Host `sessionPersistence` service.
 * @param options - phone log text, target session id, cwd, and creation time.
 * @returns the created session id, the event count, and how many source rows
 *   were dropped as unmodeled.
 */
export async function importPhoneSession(persistence, options) {
  const draft = phoneLogToV4Draft(options)
  const handle = await persistence.create(draft.header)
  try {
    if (draft.events.length > 0) {
      await handle.append(draft.events)
    }
    // Imported events are only durable once flushed; without this the session
    // would exist in-process and vanish on restart.
    await handle.flush()
  } finally {
    await handle.close()
  }
  return {
    sessionId: draft.header.id,
    eventCount: draft.events.length,
    dropped: draft.dropped,
  }
}
