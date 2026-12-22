// src/p2p/handshake.js — §7 双向认证状态机（电脑端用 role='pc'）。
import crypto from 'node:crypto'
import { deriveKeys, transcript, macPc, macPhone, timingSafeEqual } from './crypto.js'

export const HS_TIMEOUT_MS = 5000

/// 握手消息在 UDP 上以明文 JSON + 'HS1:' 前缀承载（与手机端一致）。
export const HS_PREFIX = 'HS1:'

/// 单侧握手。
/// @param options.role 'pc' | 'phone'
/// @param options.psk  32 字节 PSK
/// @param options.send (obj) => void  发一条握手 JSON
/// @param options.onReady (state) => void
/// @param options.onFail  (code) => void
export function createHandshake({ role, psk, send, onReady, onFail, log = () => {}, now = () => Date.now() } = {}) {
  const st = {
    role,
    sid: crypto.randomBytes(16),
    salts: crypto.randomBytes(32),
    challenge: crypto.randomBytes(16),
    peerSid: null,
    peerSalts: null,
    peerChallenge: null,
    done: false,
    startedAt: null,
    keys: null,
    myMac: null,
    expectMac: null,
    verifiedLocal: false,
    verifiedPeer: false,
  }
  let helloSent = false

  const fail = code => {
    if (st.done) return
    st.done = true
    log('[hs] FAIL ' + code)
    onFail?.(code)
  }

  function sendHello() {
    if (helloSent) return
    helloSent = true
    st.startedAt = now()
    send({ t: 'hello', sid: st.sid.toString('hex'), salts: st.salts.toString('hex'), challenge: st.challenge.toString('hex'), role })
  }

  function handle(msg) {
    if (st.done) return
    if (st.startedAt !== null && now() - st.startedAt > HS_TIMEOUT_MS) return fail('HANDSHAKE_TIMEOUT')
    switch (msg.t) {
      case 'hello': {
        if (st.peerChallenge !== null) break
        const peerSid = Buffer.from(String(msg.sid), 'hex')
        const peerSalts = Buffer.from(String(msg.salts), 'hex')
        const peerChallenge = Buffer.from(String(msg.challenge), 'hex')
        if (peerChallenge.length !== 16 || peerSalts.length !== 32) return fail('AUTH_FAILED')
        st.peerSid = peerSid
        st.peerSalts = peerSalts
        st.peerChallenge = peerChallenge
        if (role === 'phone') {
          if (msg.role !== 'pc') return fail('AUTH_FAILED')
          st.sid = peerSid
          st.salts = peerSalts
        } else if (msg.role !== 'phone') {
          return fail('AUTH_FAILED')
        }
        const chPc = role === 'pc' ? st.challenge : peerChallenge
        const chPh = role === 'pc' ? peerChallenge : st.challenge
        st.keys = deriveKeys(psk, st.salts, st.sid)
        st.myMac = role === 'pc' ? macPc(st.keys.authKey, chPc, chPh) : macPhone(st.keys.authKey, chPc, chPh)
        st.expectMac = role === 'pc' ? macPhone(st.keys.authKey, chPc, chPh) : macPc(st.keys.authKey, chPc, chPh)
        sendHello()
        send({ t: 'auth', mac: st.myMac.toString('hex') })
        st.verifiedLocal = true
        if (st.verifiedPeer) { st.done = true; send({ t: 'ready' }); onReady?.(st) }
        break
      }
      case 'auth': {
        if (st.expectMac === null) return fail('AUTH_FAILED')
        const got = Buffer.from(String(msg.mac), 'hex')
        if (!timingSafeEqual(got, st.expectMac)) return fail('AUTH_FAILED')
        st.verifiedPeer = true
        if (st.verifiedLocal) { st.done = true; send({ t: 'ready' }); onReady?.(st) }
        break
      }
      case 'ready': {
        if (!st.verifiedPeer) return fail('AUTH_FAILED')
        st.done = true
        onReady?.(st)
        break
      }
      default:
        fail('AUTH_FAILED')
    }
  }

  /// 地址变化后补发 hello（只在对端 hello 还没到时调用；幂等）。
  function resendHello() {
    if (helloSent) { send({ t: 'hello', sid: st.sid.toString('hex'), salts: st.salts.toString('hex'), challenge: st.challenge.toString('hex'), role }); return }
    sendHello()
  }

  return {
    state: st,
    start: () => { if (role === 'pc') sendHello() },
    resendHello,
    onMessage: handle,
    keys: () => st.keys,
  }
}
