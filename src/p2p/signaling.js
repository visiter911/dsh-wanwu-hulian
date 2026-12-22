// src/p2p/signaling.js — rendezvous（信箱式发现）：注册本端候选、取对端候选。
//
// 字段与手机端 dsh-flutter/lib/dsh/p2p/signaling.dart 以及实验版 broker 一致：
//   POST /register { peerId, candidates:[{ip,port,type}], token }
//   GET  /peer/:id → { peerId, candidates, token }
import http from 'node:http'

function post(url, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(url)
    const data = Buffer.from(JSON.stringify(body), 'utf8')
    const req = http.request({
      host: u.hostname, port: u.port, path: u.pathname, method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': String(data.length) },
      timeout: 10_000,
    }, res => {
      let text = ''
      res.on('data', c => { text += c })
      res.on('end', () => {
        try { resolve(JSON.parse(text)) } catch (error) { reject(error) }
      })
    })
    req.on('error', reject)
    req.on('timeout', () => req.destroy(new Error('signaling timeout')))
    req.end(data)
  })
}

function get(url) {
  return new Promise((resolve, reject) => {
    const u = new URL(url)
    const req = http.request({ host: u.hostname, port: u.port, path: u.pathname, method: 'GET', timeout: 10_000 }, res => {
      let text = ''
      res.on('data', c => { text += c })
      res.on('end', () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(text) }) } catch (error) { reject(error) }
      })
    })
    req.on('error', reject)
    req.on('timeout', () => req.destroy(new Error('signaling timeout')))
    req.end()
  })
}

/// 注册本端候选。
export async function registerPeer(brokerUrl, { peerId, candidates, token = '' }) {
  const base = brokerUrl.endsWith('/') ? brokerUrl : brokerUrl + '/'
  return post(base + 'register', { peerId, candidates, token })
}

/// 取对端候选；未注册返回 null。
export async function fetchPeer(brokerUrl, peerId) {
  const base = brokerUrl.endsWith('/') ? brokerUrl : brokerUrl + '/'
  const r = await get(base + 'peer/' + encodeURIComponent(peerId))
  if (r.status === 404) return null
  return r.body
}
