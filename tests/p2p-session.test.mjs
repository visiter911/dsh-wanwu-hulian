// tests/p2p-session.test.mjs — PSK 解析、peer-reflexive 来源校正、hello 重发。
import assert from 'node:assert/strict'
import test from 'node:test'
import dgram from 'node:dgram'

import { ParsePskHex, P2pSession, KNOCK } from '../src/p2p/session.js'
import { HS_PREFIX } from '../src/p2p/handshake.js'
import { effectivePolicy } from '../src/policy.js'

test('PSK 只接受 64 hex（trim 后解码成 32 字节）', () => {
  const hex = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'
  const bytes = ParsePskHex('  ' + hex.toUpperCase() + '\n')
  assert.equal(bytes.length, 32)
  assert.equal(bytes.toString('hex'), hex)
  assert.throws(() => ParsePskHex(hex.slice(0, 63)), /64 个十六进制字符/)
  assert.throws(() => ParsePskHex('z'.repeat(64)), /非十六进制/)
  assert.throws(() => ParsePskHex(''), /64 个十六进制字符/)
})

test('parse 后的 PSK 与手写 hex 完全等价（不会被当成 UTF-8 字符串）', () => {
  const hex = 'ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100'
  const a = ParsePskHex(hex)
  // 若按 UTF-8 编字符串，长度会是 64；这里必须保持 32。
  assert.notEqual(a.length, hex.length)
})

/// 起一个能收发 UDP 的假对端（直接调 session.onDatagram）。
function makeSession() {
  const s = new P2pSession({
    peerId: 'wanwu-pc',
    brokerUrl: 'http://127.0.0.1:1',
    psk: '00'.repeat(32),
    policy: effectivePolicy(undefined),
    getGateway: () => undefined,
    log: () => {},
  })
  s.sock = { send() {}, close() {} }
  s.pskBytes = ParsePskHex(s.psk)
  return s
}

test('knock 从新来源到达：更新 peerAddr、回敲、补发 hello', () => {
  const s = makeSession()
  const sent = []
  s.sock.send = (buf, port, ip) => sent.push({ buf: Buffer.from(buf), port, ip })
  // 先造一个错的目标地址（模拟从 broker 候选里猜错）。
  s.peerAddr = { ip: '203.0.113.9', port: 1, type: 'srflx' }
  // 握手已开始但还没收到对端 hello。
  let resent = 0
  s.hs = { state: { done: false, peerChallenge: null }, resendHello: () => { resent += 1 }, onMessage: () => {} }
  s.onDatagram(Buffer.from(KNOCK, 'utf8'), { address: '203.0.113.77', port: 4242 })
  assert.deepEqual(s.peerAddr, { ip: '203.0.113.77', port: 4242, type: 'prflx' })
  assert.equal(resent, 1, '地址变化后必须补发 hello')
  assert.equal(sent.length, 1, '必须回一个 knock')
  assert.equal(sent[0].buf.toString('utf8'), KNOCK)
  assert.equal(sent[0].ip, '203.0.113.77')
})

test('同一来源重复 knock 不再补发 hello，也**不再回敲**（防 ping-pong）', () => {
  const s = makeSession()
  const sent = []
  s.sock.send = (buf, port, ip) => sent.push({ port, ip })
  s.peerAddr = null
  let resent = 0
  s.hs = { state: { done: false, peerChallenge: null }, resendHello: () => { resent += 1 }, onMessage: () => {} }
  s.onDatagram(Buffer.from(KNOCK, 'utf8'), { address: '203.0.113.5', port: 5000 })
  assert.equal(resent, 1)
  assert.equal(sent.length, 1, '首个 knock 必须回一个')
  // 同源再来 10 个 knock：一个都不许回（真机 ping-pong 就是这么炸的）
  for (let i = 0; i < 10; i += 1) {
    s.onDatagram(Buffer.from(KNOCK, 'utf8'), { address: '203.0.113.5', port: 5000 })
  }
  assert.equal(resent, 1, '地址没变就不重发 hello')
  assert.equal(sent.length, 1, '同源重复 knock 不许再回敲（否则两端无限互弹）')
})

test('换一个新来源 knock：再回一次（每 endpoint 一次）', () => {
  const s = makeSession()
  const sent = []
  s.sock.send = (buf, port, ip) => sent.push({ port, ip })
  s.peerAddr = null
  s.hs = null
  s.onDatagram(Buffer.from(KNOCK, 'utf8'), { address: '203.0.113.5', port: 5000 })
  s.onDatagram(Buffer.from(KNOCK, 'utf8'), { address: '203.0.113.5', port: 5000 })
  s.onDatagram(Buffer.from(KNOCK, 'utf8'), { address: '203.0.113.9', port: 6000 })
  assert.equal(sent.length, 2, '新来源要回一个')
  assert.equal(sent[0].ip, '203.0.113.5')
  assert.equal(sent[1].ip, '203.0.113.9')
})

test('HS1 hello 从新来源到达也会校正 peerAddr 并交给握手', () => {
  const s = makeSession()
  s.sock.send = () => {}
  const got = []
  s.hs = { state: { done: false, peerChallenge: null }, resendHello: () => {}, onMessage: m => got.push(m.t) }
  const payload = Buffer.from(HS_PREFIX + JSON.stringify({ t: 'hello', sid: '00'.repeat(16), salts: '11'.repeat(32), challenge: '22'.repeat(16), role: 'phone' }), 'utf8')
  s.onDatagram(payload, { address: '203.0.113.88', port: 6001 })
  assert.equal(s.peerAddr.ip, '203.0.113.88')
  assert.deepEqual(got, ['hello'])
})
