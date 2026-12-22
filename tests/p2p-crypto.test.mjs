// tests/p2p-crypto.test.mjs — JS-JS 向量与握手（与手机端 §11 固定向量同规格）。
import assert from 'node:assert/strict'
import test from 'node:test'

import { deriveKeys, infoBytes, transcript, macPc, macPhone, sealFrame, openFrame, hkdf } from '../src/p2p/crypto.js'
import { createHandshake, HS_PREFIX } from '../src/p2p/handshake.js'

const hex = s => Buffer.from(s, 'hex')

test('§11.1/§11.2 派生的三把密钥与二条 info 逐字节相同', () => {
  const PSK = hex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')
  const SALTS = hex('1111111111111111111111111111111111111111111111111111111111111111')
  const SID = hex('a1a2a3a4a5a6a7a8a9aaabacadaeafb0')
  assert.equal(infoBytes('dsh-p2p-v1/auth', SID).toString('hex'), '6473682d7032702d76312f61757468' + 'a1a2a3a4a5a6a7a8a9aaabacadaeafb0')
  const k = deriveKeys(PSK, SALTS, SID)
  assert.equal(k.authKey.toString('hex'), 'cceb14da970b9ec02e1fc201b0819149fb285eb64653ea8dbb17297ff04f6688')
  assert.equal(k.kPhone2Pc.toString('hex'), '0abbed83091be6c5ac50d3fb62f6da077b377d370346b9505b09eed9a1d35ec0')
  assert.equal(k.kPc2Phone.toString('hex'), '845ef3f709e9a2d238409f8bed4ea9172b1aa2d41e2d4792ce4d60be8942b5e4')
})

test('§11.3 transcript 与双 MAC 逐字节相同', () => {
  const PSK = hex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')
  const SALTS = hex('1111111111111111111111111111111111111111111111111111111111111111')
  const SID = hex('a1a2a3a4a5a6a7a8a9aaabacadaeafb0')
  const k = deriveKeys(PSK, SALTS, SID)
  const chPc = hex('c0c1c2c3c4c5c6c7c8c9cacbcccdcecf')
  const chPh = hex('d0d1d2d3d4d5d6d7d8d9dadbdcdddedf')
  assert.equal(transcript(chPc, chPh).toString('hex'),
    '6473682d7032702d76317c68616e647368616b657c70633dc0c1c2c3c4c5c6c7c8c9cacbcccdcecf7c70686f6e653dd0d1d2d3d4d5d6d7d8d9dadbdcdddedf')
  assert.equal(macPc(k.authKey, chPc, chPh).toString('hex'), 'c7fbe3fd824cba8b7c7b14d535c4f4b5ab72894eef59f806005cd9bbdde4562f')
  assert.equal(macPhone(k.authKey, chPc, chPh).toString('hex'), '473af4507a6c2127e230076f60bd3cb1d7f48b8263e57737ec104ef2fde7e0b0')
})

test('§11.4 12B nonce 口径的密文+tag 逐字节相同', () => {
  const PSK = hex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')
  const SALTS = hex('1111111111111111111111111111111111111111111111111111111111111111')
  const SID = hex('a1a2a3a4a5a6a7a8a9aaabacadaeafb0')
  const k = deriveKeys(PSK, SALTS, SID)
  const frame = sealFrame(k.kPhone2Pc, hex('010203040506'), 'p2c', 1, Buffer.from('hello dsh p2p'))
  assert.equal(frame.subarray(8).toString('hex'), 'f16636769d5c41406f2d36922285675825bc5d22b43562ca14dd2c59e2')
})

test('握手：pc 与 phone 互认成功，错误 PSK 判 AUTH_FAILED', () => {
  const good = Buffer.from('0'.repeat(32), 'utf8')
  const bad = Buffer.from('1'.repeat(32), 'utf8')
  const wire = []
  const fails = []
  const mk = (role, psk) => {
    const peer = { value: null }
    const hs = createHandshake({ role, psk, send: obj => { wire.push({ role, obj }) }, onFail: c => fails.push(c) })
    hs.peer = peer
    return hs
  }
  const pc = mk('pc', good)
  const ph = mk('phone', good)
  pc.start()
  // 同步把 wire 里的消息投递到对端
  const pump = () => {
    for (let i = 0; i < 20 && wire.length > 0; i += 1) {
      const item = wire.shift()
      ;(item.role === 'pc' ? ph : pc).onMessage(item.obj)
    }
  }
  pump()
  assert.equal(pc.state.done, true)
  assert.equal(ph.state.done, true)
  assert.equal(fails.length, 0)

  const wire2 = []
  const fails2 = []
  const mk2 = (role, psk) => {
    const hs = createHandshake({ role, psk, send: obj => wire2.push({ role, obj }), onFail: c => fails2.push(c) })
    return hs
  }
  const pc2 = mk2('pc', good)
  const ph2 = mk2('phone', bad)
  pc2.start()
  for (let i = 0; i < 20 && wire2.length > 0; i += 1) {
    const item = wire2.shift()
    ;(item.role === 'pc' ? ph2 : pc2).onMessage(item.obj)
  }
  assert.ok(fails2.includes('AUTH_FAILED'), 'wrong psk must not authenticate')
})
