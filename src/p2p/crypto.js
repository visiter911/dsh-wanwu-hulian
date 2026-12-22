// src/p2p/crypto.js — 与手机端 dsh-flutter/lib/dsh/p2p/crypto.dart 同规格。
//
//   HKDF-SHA256 派生：auth_key / k_phone2pc / k_pc2phone / nonce 前缀(6B)
//   握手：hello(sid,salts,challenge,role) → auth{mac} → ready
//   数据帧：ver(1)|flags(1)|seq(uint48 BE)|ct|tag(16)，
//          nonce = 6B HKDF 前缀 || 6B seq = 12B，AAD = 'dsh-p2p-v1|data|<dir>|<seq>'
import crypto from 'node:crypto'

export const INFO = {
  auth: 'dsh-p2p-v1/auth',
  phone2pc: 'dsh-p2p-v1/data/phone2pc',
  pc2phone: 'dsh-p2p-v1/data/pc2phone',
  nonce: 'dsh-p2p-v1/nonce',
}

export const FRAME_VER = 0x01
export const MAX_FRAME_PLAINTEXT = 64 * 1024
export const REPLAY_LIMIT = 8

/// info = UTF8(prefix) || SID（直接拼接）。
export function infoBytes(prefix, sid) {
  return Buffer.concat([Buffer.from(prefix, 'utf8'), sid])
}

/// HKDF-SHA256（RFC5869）：单块足够（目标 32B / 6B）。
export function hkdf(ikm, salt, info, len = 32) {
  const prk = crypto.createHmac('sha256', salt).update(ikm).digest()
  const out = []
  let prev = Buffer.alloc(0)
  for (let counter = 1; out.length * 32 < len; counter += 1) {
    const t = crypto.createHmac('sha256', prk)
      .update(Buffer.concat([prev, info, Buffer.from([counter])]))
      .digest()
    out.push(t)
    prev = t
  }
  return Buffer.concat(out).subarray(0, len)
}

/// §6 派生三把密钥 + §8 nonce 前缀（6B）。
export function deriveKeys(psk, salts, sid) {
  return {
    authKey: hkdf(psk, salts, infoBytes(INFO.auth, sid), 32),
    kPhone2Pc: hkdf(psk, salts, infoBytes(INFO.phone2pc, sid), 32),
    kPc2Phone: hkdf(psk, salts, infoBytes(INFO.pc2phone, sid), 32),
    noncePrefix: hkdf(psk, salts, infoBytes(INFO.nonce, sid), 6),
  }
}

/// §7 transcript："dsh-p2p-v1|handshake|pc=" || chPc || "|phone=" || chPhone
export function transcript(chPc, chPhone) {
  return Buffer.concat([
    Buffer.from('dsh-p2p-v1|handshake|pc=', 'utf8'), chPc,
    Buffer.from('|phone=', 'utf8'), chPhone,
  ])
}

/// mac_pc = HMAC(authKey, "pc|" || chPc || "|" || chPhone || "|" || transcript)
export function macPc(authKey, chPc, chPhone) {
  return crypto.createHmac('sha256', authKey)
    .update(Buffer.concat([Buffer.from('pc|'), chPc, Buffer.from('|'), chPhone, Buffer.from('|'), transcript(chPc, chPhone)]))
    .digest()
}

/// mac_phone = HMAC(authKey, "phone|" || chPhone || "|" || chPc || "|" || transcript)
export function macPhone(authKey, chPc, chPhone) {
  return crypto.createHmac('sha256', authKey)
    .update(Buffer.concat([Buffer.from('phone|'), chPhone, Buffer.from('|'), chPc, Buffer.from('|'), transcript(chPc, chPhone)]))
    .digest()
}

/// 等时比较。
export function timingSafeEqual(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length) return false
  return crypto.timingSafeEqual(a, b)
}

function aadFor(dir, seq) { return Buffer.from('dsh-p2p-v1|data|' + dir + '|' + seq, 'utf8') }

function nonceFor(prefix6, seq) {
  const tail = Buffer.alloc(6)
  let v = BigInt(seq)
  for (let i = 5; i >= 0; i -= 1) { tail[i] = Number(v & 0xffn); v >>= 8n }
  return Buffer.concat([prefix6, tail])
}

/// 加密一帧。
export function sealFrame(key, prefix6, dir, seq, plaintext, flags = 0) {
  const seqBuf = Buffer.alloc(6)
  let v = BigInt(seq)
  for (let i = 5; i >= 0; i -= 1) { seqBuf[i] = Number(v & 0xffn); v >>= 8n }
  const c = crypto.createCipheriv('aes-256-gcm', key, nonceFor(prefix6, seq))
  c.setAAD(aadFor(dir, seq), { plaintextLength: plaintext.length })
  const ct = Buffer.concat([c.update(plaintext), c.final()])
  return Buffer.concat([Buffer.from([FRAME_VER, flags]), seqBuf, ct, c.getAuthTag()])
}

/// 解密一帧；严格 seq 单调 + 连续多次回退判 REPLAY_ATTACK。
export function openFrame(key, prefix6, dir, buf, state) {
  if (buf.length < 8 + 16) return { ok: false, error: 'SHORT_FRAME' }
  if (buf[0] !== FRAME_VER) return { ok: false, error: 'VERSION' }
  const flags = buf[1]
  if ((flags & ~0x01) !== 0) return { ok: false, error: 'FLAGS' }
  let seq = 0n
  for (let i = 0; i < 6; i += 1) seq = (seq << 8n) | BigInt(buf[2 + i])
  if (seq <= state.recvSeq) {
    state.replayStrikes = (state.replayStrikes ?? 0) + 1
    if (state.replayStrikes >= REPLAY_LIMIT) return { ok: false, error: 'REPLAY_ATTACK', seq }
    return { ok: false, error: 'REPLAY', seq }
  }
  const ct = buf.subarray(8, buf.length - 16)
  if (ct.length > MAX_FRAME_PLAINTEXT) return { ok: false, error: 'TOO_LARGE', seq }
  try {
    const dc = crypto.createDecipheriv('aes-256-gcm', key, nonceFor(prefix6, seq))
    dc.setAAD(aadFor(dir, seq), { plaintextLength: ct.length })
    dc.setAuthTag(buf.subarray(buf.length - 16))
    const plain = Buffer.concat([dc.update(ct), dc.final()])
    state.recvSeq = seq
    state.replayStrikes = 0
    return { ok: true, flags, seq, plaintext: plain }
  } catch {
    return { ok: false, error: 'AUTH_TAG', seq }
  }
}
