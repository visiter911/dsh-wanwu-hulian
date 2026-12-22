// tests/p2p-direction.test.mjs —— 跨端方向口径回归（真机 AUTH_TAG 的根因）。
//
// 手机端 dsh-flutter/lib/dsh/p2p/handshake.dart:216-217：
//   phone 的 sendDir = 'p2c'、recvDir = 'c2p'（发送用 kPhone2Pc，接收用 kPc2Phone）。
// 因此 PC 端必须**发 'c2p'、收 'p2c'**。早先 src/p2p/session.js 写成了发 'p2c'、收 'c2p'，
// 两端同名字符串指向相反方向，跨端每帧都 AUTH_TAG（真机联调实测）。
//
// 这里用「模拟手机」的收发方式与**会话对象本身**的 sendPlain/onDatagram 对拍：
// 直接把 session.sendPlain 覆写成记录帧、把 onDatagram 传入手机帧，断言两个方向都能解。
import assert from 'node:assert/strict'
import test from 'node:test'

import { P2pSession, ParsePskHex } from '../src/p2p/session.js'
import { createHandshake } from '../src/p2p/handshake.js'
import { sealFrame, openFrame } from '../src/p2p/crypto.js'
import { effectivePolicy } from '../src/policy.js'

const PSK = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'

/// 建一个「PC + 手机」都已 ready 的会话对（PC 侧用真实 P2pSession 的方法）。
function readyPair() {
  const session = new P2pSession({
    peerId: 'wanwu-pc',
    brokerUrl: 'http://127.0.0.1:1',
    psk: PSK,
    policy: effectivePolicy(undefined),
    getGateway: () => undefined,
    log: () => {},
  })
  // 不碰网络：直接给会话一个「已握手完成」的钥匙与源地址。
  const keys = {
    kPhone2Pc: Buffer.alloc(32, 1),
    kPc2Phone: Buffer.alloc(32, 2),
    noncePrefix: Buffer.alloc(6, 3),
    authKey: Buffer.alloc(32, 4),
  }
  session.hs = { state: { done: true }, keys: () => keys }
  session.peerAddr = { ip: '203.0.113.7', port: 4242, type: 'prflx' }
  session.sendSeq = 0n
  session.reliable = { onFrame: () => {} }
  session.sock = { send: () => {} }
  return { session, keys }
}

test('PC 发出的一帧，模拟手机用 recvDir=c2p / kPc2Phone 能解开', () => {
  const { session, keys } = readyPair()
  const sent = []
  session.sock.send = buf => sent.push(Buffer.from(buf))
  session.sendPlain('hello from pc')
  assert.equal(sent.length, 1)

  // 手机端解析：openFrame(kPc2Phone, nonce, 'c2p', frame)
  const st = { recvSeq: -1n, replayStrikes: 0 }
  const dec = openFrame(keys.kPc2Phone, keys.noncePrefix, 'c2p', sent[0], st)
  assert.equal(dec.ok, true, 'PC->phone 方向必须能解（AUTH_TAG 就是这里写反导致的）')
  assert.equal(dec.plaintext.toString('utf8'), 'hello from pc')
})

test('模拟手机发出的一帧（sendDir=p2c / kPhone2Pc），PC 的 onDatagram 能解开并交给可靠层', () => {
  const { session, keys } = readyPair()
  const delivered = []
  session.reliable = { onFrame: text => delivered.push(text) }
  const st = { recvSeq: -1n, replayStrikes: 0 }
  // 手机：sealFrame(kPhone2Pc, nonce, 'p2c', seq=1)
  const frame = sealFrame(keys.kPhone2Pc, keys.noncePrefix, 'p2c', 1n, Buffer.from('req from phone'))
  session.onDatagram(frame, { address: '203.0.113.7', port: 4242 })
  assert.deepEqual(delivered, ['req from phone'], 'phone->PC 方向必须能解')
})

test('方向写反时必须失败（用旧口径自检，确保这个测试真能抓 bug）', () => {
  const { keys } = readyPair()
  const wrong = sealFrame(keys.kPc2Phone, keys.noncePrefix, 'p2c', 1n, Buffer.from('x'))
  const st = { recvSeq: -1n, replayStrikes: 0 }
  const dec = openFrame(keys.kPc2Phone, keys.noncePrefix, 'c2p', wrong, st)
  assert.equal(dec.ok, false, 'AAD/方向不一致必须解不开（否则测试形同虚设）')
})

test('PSK 解析仍是 64 hex -> 32 字节（与手机同口径）', () => {
  assert.equal(ParsePskHex(PSK).length, 32)
})
