// tests/p2p-transport.test.mjs — RPC 成功/错误、mux open/item/end、策略拒绝、白名单不放宽。
import assert from 'node:assert/strict'
import test from 'node:test'

import { P2pApp } from '../src/p2p/transport.js'
import { effectivePolicy } from '../src/policy.js'

/// 假网关：invoke 计数并按端点回值；stream 按请求给一串条目。
function fakeGateway({ failOn = '' } = {}) {
  const invoked = []
  const streamed = []
  return {
    invoked,
    streamed,
    async invoke({ namespace, method, args }) {
      const endpoint = method === '' ? namespace : namespace + '/' + method
      invoked.push(endpoint)
      if (endpoint === failOn) {
        const error = new Error('upstream refused')
        error.code = 'forbidden'
        throw error
      }
      return { endpoint, echo: args }
    },
    async stream({ namespace, method, args, signal }) {
      const endpoint = method === '' ? namespace : namespace + '/' + method
      streamed.push(endpoint)
      const items = [{ type: 'baseline', endpoint }]
      return {
        async *[Symbol.asyncIterator]() {
          for (const item of items) {
            if (signal?.aborted) return
            yield item
          }
        },
      }
    },
  }
}

function makeApp(options = {}) {
  const sent = []
  const app = new P2pApp({ send: text => sent.push(JSON.parse(text)), gateway: options.gateway, policy: options.policy ?? effectivePolicy(undefined), log: () => {} })
  return { app, sent }
}

test('RPC 成功：返回 {t:res,id,ok:true,value}', async () => {
  const gw = fakeGateway()
  const { app, sent } = makeApp({ gateway: gw })
  app.onMessage(JSON.stringify({ t: 'req', id: 7, endpoint: 'models/catalog', args: { a: 1 } }))
  await new Promise(r => setTimeout(r, 20))
  const res = sent.find(f => f.t === 'res')
  assert.equal(res.id, 7)
  assert.equal(res.ok, true)
  assert.equal(res.value.endpoint, 'models/catalog')
  assert.deepEqual(gw.invoked, ['models/catalog'])
})

test('RPC 错误：{ok:false, error:{code,message}}', async () => {
  const gw = fakeGateway({ failOn: 'session/messages' })
  const { app, sent } = makeApp({ gateway: gw })
  app.onMessage(JSON.stringify({ t: 'req', id: 9, endpoint: 'session/messages', args: {} }))
  await new Promise(r => setTimeout(r, 20))
  const res = sent.find(f => f.t === 'res')
  assert.equal(res.ok, false)
  assert.equal(res.error.code, 'forbidden')
})

test('策略拒绝：硬拒端点不下发到网关，回 forbidden', async () => {
  const gw = fakeGateway()
  const { app, sent } = makeApp({ gateway: gw })
  app.onMessage(JSON.stringify({ t: 'req', id: 3, endpoint: 'shell/run', args: {} }))
  await new Promise(r => setTimeout(r, 20))
  assert.equal(gw.invoked.length, 0, 'gateway must not be reached')
  assert.equal(sent[0].error.code, 'forbidden')
})

test('P2P 不放宽：自定义断电策略仍生效', async () => {
  const gw = fakeGateway()
  const policy = { allow: ['models/catalog'], deny: [] }
  const { app, sent } = makeApp({ gateway: gw, policy })
  app.onMessage(JSON.stringify({ t: 'req', id: 4, endpoint: 'session/list', args: {} }))
  await new Promise(r => setTimeout(r, 20))
  assert.equal(gw.invoked.length, 0)
  assert.equal(sent[0].error.code, 'forbidden')
})

test('mux：open → item → end 三段回包', async () => {
  const gw = fakeGateway()
  const { app, sent } = makeApp({ gateway: gw })
  app.onMessage(JSON.stringify({ t: 'mux', payload: JSON.stringify({ type: 'open', streamId: 's1', endpoint: 'workspace/follow', payload: { args: {} } }) }))
  await new Promise(r => setTimeout(r, 30))
  const frames = sent.map(f => JSON.parse(f.payload)).filter(f => f.streamId === 's1')
  assert.equal(frames[0].type, 'item')
  assert.equal(frames.at(-1).type, 'end')
  assert.deepEqual(gw.streamed, ['workspace/follow'])
})

test('mux：被拒端点回 open-failed，不调 gateway.stream', async () => {
  const gw = fakeGateway()
  const { app, sent } = makeApp({ gateway: gw })
  app.onMessage(JSON.stringify({ t: 'mux', payload: JSON.stringify({ type: 'open', streamId: 's2', endpoint: 'shell/run' }) }))
  await new Promise(r => setTimeout(r, 30))
  const frames = sent.map(f => JSON.parse(f.payload))
  assert.equal(frames[0].type, 'open-failed')
  assert.equal(frames[0].error.code, 'forbidden')
  assert.equal(gw.streamed.length, 0)
})

test('mux：$events 无斜杠端点 namespace 不拆错', async () => {
  const gw = fakeGateway()
  const { app } = makeApp({ gateway: gw })
  app.onMessage(JSON.stringify({ t: 'mux', payload: JSON.stringify({ type: 'open', streamId: 's3', endpoint: '$events' }) }))
  await new Promise(r => setTimeout(r, 30))
  assert.deepEqual(gw.streamed, ['$events'])
})
