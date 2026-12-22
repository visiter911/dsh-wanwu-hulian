// src/p2p/stun.js — 最小 RFC5389 STUN Binding 客户端（仅用 node:dgram / node:crypto）。
//
// 与手机端 dsh-flutter/lib/dsh/p2p/stun.dart 同规格：XOR-MAPPED-ADDRESS 解析、
// 可用调用方已绑定的 socket 发请求（这样 srflx 端口 == 真实收包端口）。
import dgram from 'node:dgram'
import { randomBytes } from 'node:crypto'

const MAGIC = 0x2112a442

export function encodeBindingRequest(txid = randomBytes(12)) {
  const buf = Buffer.alloc(20)
  buf.writeUInt16BE(0x0001, 0) // Binding Request
  buf.writeUInt16BE(0, 2)       // length = 0
  buf.writeUInt32BE(MAGIC, 4)
  txid.copy(buf, 8)
  return buf
}

function xorIpv4(ip) {
  const parts = ip.split('.').map(Number)
  const magic = [0x21, 0x12, 0xa4, 0x42]
  return parts.map((p, i) => p ^ magic[i])
}

export function decodeStun(buf) {
  if (buf.length < 20) return null
  if (buf.readUInt32BE(4) !== MAGIC) return null
  const type = buf.readUInt16BE(0)
  const len = buf.readUInt16BE(2)
  const attrs = {}
  let at = 20
  const end = Math.min(buf.length, 20 + len)
  while (at + 4 <= end) {
    const t = buf.readUInt16BE(at)
    const l = buf.readUInt16BE(at + 2)
    const v = buf.subarray(at + 4, at + 4 + l)
    if (t === 0x0020 && l >= 8 && v[1] === 0x01) {
      const port = v.readUInt16BE(2) ^ (MAGIC >>> 16)
      const ip = Buffer.from(v.subarray(4, 8))
      for (let i = 0; i < 4; i += 1) ip[i] ^= [0x21, 0x12, 0xa4, 0x42][i]
      attrs.xorMapped = { ip: ip.join('.'), port }
    } else if (t === 0x0001 && l >= 8 && v[1] === 0x01) {
      attrs.mapped = { ip: v.subarray(4, 8).join('.'), port: v.readUInt16BE(2) }
    }
    at += 4 + l + ((4 - (l % 4)) % 4)
  }
  return { type, attrs }
}

/// 本地 STUN responder：回 XOR-MAPPED-ADDRESS = 请求来源。
export function startStunResponder({ bind = '0.0.0.0', port = 3478 } = {}) {
  const sock = dgram.createSocket('udp4')
  const ready = new Promise((res, rej) => {
    sock.once('error', rej)
    sock.bind(port, bind, () => res(sock.address()))
  })
  sock.on('message', (msg, rinfo) => {
    if (msg.length < 20 || msg.readUInt16BE(0) !== 0x0001) return
    const head = Buffer.from(msg.subarray(0, 20))
    head.writeUInt16BE(0x0101, 0) // Binding Success Response
    const val = Buffer.alloc(8)
    val[1] = 0x01
    val.writeUInt16BE(rinfo.port ^ (MAGIC >>> 16), 2)
    xorIpv4(rinfo.address).forEach((b, i) => { val[4 + i] = b })
    const attr = Buffer.alloc(12)
    attr.writeUInt16BE(0x0020, 0)
    attr.writeUInt16BE(8, 2)
    val.copy(attr, 4)
    const resp = Buffer.concat([head, attr])
    resp.writeUInt16BE(attr.length, 2)
    sock.send(resp, rinfo.port, rinfo.address)
  })
  return { sock, ready, close: () => { try { sock.close() } catch {} } }
}

/// 对 STUN 服务器发 Binding Request，返回 { ip, port }（= srflx 候选）。
export function stunQuery(host, port, timeoutMs = 1500, existing = null) {
  // existing: 用调用方已绑定的 socket 发 STUN（srflx 端口 == 真实收包端口）。
  return new Promise((resolve, reject) => {
    const owned = existing === null
    const sock = existing ?? dgram.createSocket('udp4')
    const cleanup = () => { if (owned) { try { sock.close() } catch {} } }
    const txid = randomBytes(12)
    const timer = setTimeout(() => { cleanup(); reject(new Error('stun timeout')) }, timeoutMs)
    sock.on('message', msg => {
      clearTimeout(timer)
      cleanup()
      const dec = decodeStun(msg)
      const m = dec?.attrs?.xorMapped ?? dec?.attrs?.mapped
      if (!m) return reject(new Error('no mapped address'))
      resolve(m)
    })
    const go = () => sock.send(encodeBindingRequest(txid), port, host)
    if (owned) sock.bind(0, '0.0.0.0', go)
    else go()
  })
}
