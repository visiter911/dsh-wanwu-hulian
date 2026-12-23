/**
 * dsh-lan-bridge — dedicated phone↔desktop channel (Host half).
 *
 * The bridge is an *isolated* second WebServer: it binds its own address and
 * port over TLS and registers only the five /bridge/* routes. The GUI listener
 * keeps its loopback bind and browser Cookie, and Cordis webServer isolation
 * keeps bridge request and upgrade events away from GUI listeners, so exposing
 * the bridge never exposes the GUI's Remote surface.
 *
 * What a paired device may call is decided by src/policy.js. Shell execution,
 * remote writes, plugin management, and settings mutation stay refused no matter
 * how the allow list is written.
 *
 * @module dsh-lan-bridge
 */

import { WebServer } from '@deepseek-ai/dsh-host-webserver'
import { join } from 'node:path'
import WebSocket, { WebSocketServer } from 'ws'

import {
  createTicketSecret, decodeRawPublicKey, issueTicket, validateTicket, verifyNonceSignature,
} from './src/identity.js'
import { decideEndpoint, effectivePolicy } from './src/policy.js'
import { importPhoneSession } from './src/import-session.js'
import { PairingGate, DEFAULT_PAIRING_WINDOW_MS, admitPairing } from './src/pairing.js'
import { P2pSession } from './src/p2p/session.js'
import { registerPeer } from './src/p2p/signaling.js'
import { waitPeerCandidates } from './src/p2p/wait-peer.js'
import {
  NonceTable, ensureStateDir, findPeer, readPeers, readPolicy, statePaths, upsertPeer, writePeers,
} from './src/state.js'

export const name = 'lan-bridge'
export const inject = ['webServer']
// 插件对外暴露的服务名（`ctx.set` 必须先 provide 才能写）。
export const provide = ['lanBridgePairing']

/** Route paths owned by the bridge; nothing else is registered on this listener. */
export const PAIR_PATH = '/bridge/pair'
export const AUTH_PATH = '/bridge/auth'
export const RPC_PATH = '/bridge/rpc'
export const IMPORT_PATH = '/bridge/import'
export const MUX_PATH = '/bridge/mux'

export const NONCE_TTL_MS = 60_000
export const TICKET_TTL_MS = 15 * 60_000
/** Largest JSON body accepted; pairing and RPC arguments are small. */
const MAX_BODY_BYTES = 1 << 20

/** WebSocket close code meaning the mux protocol was violated. */
const MUX_PROTOCOL_CLOSE = 1008
/** WebSocket close code meaning only text frames are defined here. */
const MUX_CLOSE_BINARY = 1003

/** @returns request header text, tolerating a repeated header. */
function headerText(req, name) {
  const value = req.headers[name]
  return Array.isArray(value) ? value[0] : value
}

/** @returns the parsed JSON body, or undefined when absent, oversized, or invalid. */
async function readJsonBody(req) {
  const chunks = []
  let total = 0
  for await (const chunk of req) {
    total += chunk.length
    if (total > MAX_BODY_BYTES) return undefined
    chunks.push(chunk)
  }
  if (total === 0) return undefined
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    return undefined
  }
}

/** Send one JSON response and end it. */
export function sendJson(res, status, value) {
  const body = Buffer.from(JSON.stringify(value), 'utf8')
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(body.length),
    'cache-control': 'no-store',
  })
  res.end(body)
}

/**
 * Build the in-process bridge state.
 * @param options - state directory paths, optional home, and log sink.
 * @returns fresh state with a ticket secret and empty catalogs.
 */
/// 手机客户端发来的 args 形状与 0.3-rc4 的真实 Remote 签名不一致的地方，就地规整。
///
/// 背景：真实 TypertGateway 用的是**生成式严格反射**，按方法签名的参数名逐个校验；
/// 名字对不上直接报 `args fields do not match the descriptor`。
/// 手机（沿用旧桌面端习惯）对某些端点仍然包一层 `request`，而 0.3 的签名是位置参数。
///
/// 这里只做**形状映射**，不改语义、不加权限：
///   * `commands/list`、`goals/get`：签名是 `(agentId)`，手机发 `{ request: { agentId } }`。
///   * `skills/list`：签名是 `{ request }`，手机已正确，原样透传。
/// @returns 规整后的 args（未命中映射时原样返回）。
/// 由 {namespace, method} 还原 `ns/method` 端点名（规整 args 时用）。
function endpointOf(request) {
  const ns = typeof request?.namespace === 'string' ? request.namespace : ''
  const method = typeof request?.method === 'string' ? request.method : ''
  return method.length > 0 ? ns + '/' + method : ns
}

export function normalizeArgs(endpoint, args) {
  if (args === null || typeof args !== 'object' || Array.isArray(args)) return args
  const inner = args.request
  const unwrapAgentId = () => {
    if (inner === null || typeof inner !== 'object') return null
    const agentId = typeof args.agentId === 'string' ? args.agentId : inner.agentId
    return typeof agentId === 'string' && agentId.length > 0 ? agentId : null
  }
  if (endpoint === 'commands/list' || endpoint === 'goals/get') {
    const agentId = unwrapAgentId()
    return agentId === null ? args : { agentId }
  }
  return args
}
/// 给 typertGateway 的每次调用显式补上 peer（`InvokeRemoteRequest` 要求 `peer: PeerScope`）。
/// 没有 peer 时 host 侧会读未定义的 `signal`，1ms 失败。
export function withPeerScope(gw, peer) {
  if (gw === undefined || gw === null) return undefined
  if (peer === undefined || peer === null) return gw
  return {
    invoke: request => gw.invoke({
      ...request,
      args: normalizeArgs(endpointOf(request), request?.args),
      peer,
    }),
    stream: request => gw.stream({ ...request, peer }),
  }
}
export function createBridgeState(options) {
  return {
    secret: createTicketSecret(),
    peers: { peers: [] },
    // Defaults, not an empty list: pairing and auth answer before the state load
    // finishes, so a request can reach the policy check first. An empty allow list
    // would forbid every endpoint during that window — measured: rpc returned
    // `forbidden / not-in-allow-list` right after a successful auth.
    // **必须用 state.policy**（policy.json 的 allow/deny 已合并进来）。
    nonces: new NonceTable(),
    paths: options.paths,
    log: options.log ?? (() => {}),
  }
}

/**
 * Load peers, policy, and the state directory into an existing state object.
 * @param state - from {@link createBridgeState}.
 * @returns nothing; throws when a file exists but is unusable.
 */
export async function loadBridgeState(state) {
  await ensureStateDir(state.paths.dir)
  state.peers = await readPeers(state.paths.peers)
  state.policy = effectivePolicy(await readPolicy(state.paths.policy))
  return state
}

/**
 * Resolve the device a request speaks for.
 * @param req - ticket-bearing request.
 * @param state - bridge state.
 * @returns `{ peer }` on success, `{ reason }` otherwise.
 */
export function authenticateRequest(req, state) {
  const ticket = headerText(req, 'x-bridge-ticket')
  const deviceId = headerText(req, 'x-bridge-device')
  if (typeof ticket !== 'string' || typeof deviceId !== 'string') {
    return { reason: 'unauthenticated' }
  }
  const row = findPeer(state.peers, deviceId)
  if (row === undefined) return { reason: 'unknown-device' }
  if (row.revoked === true) return { reason: 'revoked' }
  if (!validateTicket(state.secret, ticket, deviceId, Date.now(), TICKET_TTL_MS)) {
    return { reason: 'unauthenticated' }
  }
  return { peer: row }
}

/**
 * Register the bridge's HTTP routes on one WebServer instance.
 * @param server - the isolated WebServer that owns these paths.
 * @param state - bridge state.
 * @param deps - pairing switch, the Host gateway `invoke`/`stream` accessor, and
 *   the session persistence the import route writes through.
 * @returns an array of disposers — one per registration, incl. the WS route.
 */
export function mountBridgeRoutes(server, state, deps) {
  // One no-server acceptor owns every mux upgrade: after the handshake ws
  // holds the socket, so a rejected request must be answered with raw HTTP
  // before this point and never touched afterwards.
  const muxServer = new WebSocketServer({ noServer: true, perMessageDeflate: false })
  const disposeUpgrade = server.registerUpgrade({
    path: MUX_PATH,
    handler: (req, socket, head) => {
      handleMux(req, socket, head, state, {
        get gateway() { return deps.gateway },
        muxServer,
      })
    },
  })
  return [
    server.register({
      kind: 'exact',
      path: PAIR_PATH,
      auth: 'anonymous',
      handler: (req, res) => { void handlePair(req, res, state, deps.pairingGate) },
    }),
    server.register({
      kind: 'exact',
      path: AUTH_PATH,
      auth: 'anonymous',
      handler: (req, res) => { void handleAuth(req, res, state) },
    }),
    server.register({
      kind: 'exact',
      path: RPC_PATH,
      auth: 'anonymous',
      handler: (req, res) => { void handleRpc(req, res, state, deps.gateway) },
    }),
    server.register({
      kind: 'exact',
      path: IMPORT_PATH,
      auth: 'anonymous',
      handler: (req, res) => { void handleImport(req, res, state, deps.persistence) },
    }),
    // Removing the route is not enough: ws tracks accepted sockets outside the
    // WebServer's own tables, so this disposer also ends them and the acceptor.
    () => {
      disposeUpgrade()
      for (const client of muxServer.clients) client.terminate()
      muxServer.close()
    },
  ]
}

/**
 * Route-level pairing handler, exported so the suite can drive real requests
 * through it (403 closed / 429 throttled / 409 already-paired) without standing
 * up a TLS listener.
 * @param req - the incoming request.
 * @param res - the response to write.
 * @param state - bridge state.
 * @param gate - the pairing gate.
 * @returns when the response has been written.
 */
/** @returns the source address of one request, for per-address throttling. */
function sourceAddress(req) {
  const remote = req.socket?.remoteAddress
  return typeof remote === 'string' && remote.length > 0 ? remote : 'unknown'
}

/**
 * Pairing: record one device public key, but only when a human opened the
 * deliberate-pairing window and the source address still has budget.
 *
 * Refusals are checked before the body is parsed and before any state changes,
 * so a refused request never writes 'peers.json' and never extends trust.
 *
 * @param req - the incoming request.
 * @param res - the response to write.
 * @param state - bridge state (peers plus paths).
 * @param gate - PairingGate holding the open window and attempt budgets.
 */
async function handlePair(req, res, state, gate) {
  if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'method-not-allowed' })
  const ip = sourceAddress(req)
  const body = await readJsonBody(req)
  const verdict = admitPairing({ gate, ip, body, peers: state.peers, decodeRawPublicKey })
  if (!verdict.ok) {
    // A re-pair attempt is worth a log line: it is the shape a hijack takes.
    if (verdict.error === 'already-paired' && body !== undefined) {
      state.log('refused re-pair of ' + String(body.deviceId))
    }
    return sendJson(res, verdict.status, { ok: false, error: verdict.error })
  }
  await writePeers(state.paths.peers, state.peers)
  state.log('paired ' + verdict.entry.deviceId)
  return sendJson(res, 200, {
    ok: true, peerId: verdict.entry.deviceId, pairedAt: verdict.entry.pairedAt,
  })
}

/** Two-step challenge/response: nonce, then signature, then a ticket. */
async function handleAuth(req, res, state) {
  if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'method-not-allowed' })
  const body = await readJsonBody(req)
  if (body === undefined || typeof body.deviceId !== 'string') {
    return sendJson(res, 400, { ok: false, error: 'bad-request' })
  }
  const row = findPeer(state.peers, body.deviceId)
  if (row === undefined) return sendJson(res, 403, { ok: false, error: 'unknown-device' })
  if (row.revoked === true) return sendJson(res, 403, { ok: false, error: 'revoked' })

  if (typeof body.signature !== 'string') {
    const issued = state.nonces.issue(body.deviceId, Date.now(), NONCE_TTL_MS)
    return sendJson(res, 200, { ok: true, nonce: issued.value, expiresAt: issued.expiresAt })
  }

  if (typeof body.nonce !== 'string') return sendJson(res, 400, { ok: false, error: 'bad-request' })
  const pending = state.nonces.consume(body.deviceId, body.nonce, Date.now())
  if (pending === undefined) return sendJson(res, 403, { ok: false, error: 'nonce-expired' })
  if (!verifyNonceSignature(body.nonce, body.signature, row.pubKey)) {
    return sendJson(res, 403, { ok: false, error: 'bad-signature' })
  }
  const issuedAt = Date.now()
  return sendJson(res, 200, {
    ok: true,
    ticket: issueTicket(state.secret, body.deviceId, issuedAt),
    expiresAt: issuedAt + TICKET_TTL_MS,
    scopes: state.policy.allow,
  })
}

/** One whitelisted unary Remote call. */
async function handleRpc(req, res, state, gateway) {
  if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'method-not-allowed' })
  const auth = authenticateRequest(req, state)
  if (auth.peer === undefined) return sendJson(res, 401, { ok: false, error: auth.reason })
  const body = await readJsonBody(req)
  if (body === undefined || typeof body.endpoint !== 'string') {
    return sendJson(res, 400, { ok: false, error: 'bad-request' })
  }
  const decision = decideEndpoint(body.endpoint, state.policy)
  if (!decision.allowed) {
    state.log('refused ' + body.endpoint + ' (' + decision.reason + ')')
    return sendJson(res, 403, { ok: false, error: 'forbidden', reason: decision.reason })
  }
  if (gateway === undefined) return sendJson(res, 503, { ok: false, error: 'bridge-down' })
  try {
    const [namespace, method] = body.endpoint.split('/')
    const value = await gateway.invoke({ namespace, method, args: body.args ?? {} })
    return sendJson(res, 200, { ok: true, rpcId: body.rpcId, value })
  } catch (error) {
    return sendJson(res, 200, {
      ok: false,
      rpcId: body.rpcId,
      error: { code: 'upstream-error', message: error instanceof Error ? error.message : String(error) },
    })
  }
}

/**
 * Import one phone session log as a native desktop session.
 *
 * The bridge body is the phone's raw `.jsonl` text plus the target cwd; the
 * import writes through `sessionPersistence` and answers with the new id, so
 * a device never needs to know how the desktop stores sessions.
 * @param req - POST request carrying `{logText, cwd, createdAt?}`.
 * @param res - response owner.
 * @param state - bridge state (ticket authentication).
 * @param persistence - Host `sessionPersistence` service.
 */
async function handleImport(req, res, state, persistence) {
  if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'method-not-allowed' })
  const auth = authenticateRequest(req, state)
  if (auth.peer === undefined) return sendJson(res, 401, { ok: false, error: auth.reason })
  const body = await readJsonBody(req)
  if (body === undefined || typeof body.logText !== 'string' || typeof body.cwd !== 'string') {
    return sendJson(res, 400, { ok: false, error: 'bad-request' })
  }
  if (persistence === undefined) return sendJson(res, 503, { ok: false, error: 'bridge-down' })
  try {
    const result = await importPhoneSession(persistence, {
      text: body.logText,
      sessionId: typeof body.sessionId === 'string' && body.sessionId.length > 0
        ? body.sessionId
        : 'session-imported-' + Date.now().toString(36),
      cwd: body.cwd,
      createdAt: typeof body.createdAt === 'number' ? body.createdAt : Date.now(),
    })
    state.log('imported session ' + result.sessionId + ' (' + String(result.eventCount) + ' events)')
    return sendJson(res, 200, { ok: true, ...result })
  } catch (error) {
    return sendJson(res, 200, {
      ok: false,
      error: { code: 'import-failed', message: error instanceof Error ? error.message : String(error) },
    })
  }
}

/**
 * Reject one upgrade with a raw HTTP status, before ws takes the socket.
 * @param socket - the socket the WebServer handed to the mux route.
 * @param status - HTTP status; 401 for a missing, stale, or revoked ticket.
 * @param reason - machine-readable reason echoed as the response body.
 */
function rejectUpgrade(socket, status, reason) {
  const body = String(reason)
  const head = [
    'HTTP/1.1 ' + String(status) + ' Unauthorized',
    'Connection: close',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Length: ' + String(Buffer.byteLength(body)),
    '',
    body,
  ].join('\r\n')
  socket.once('finish', () => { socket.destroy() })
  socket.end(head)
  // A peer that never reads the rejection must not keep the socket alive.
  const timer = setTimeout(() => { socket.destroy() }, 1_000)
  timer.unref()
}

/**
 * Mux upgrade entry point: the same ticket check as the unary routes, then a
 * handover of the socket to the no-server acceptor, which owns it afterwards.
 * @param req - upgrade request carrying x-bridge-ticket and x-bridge-device.
 * @param socket - raw socket; ownership transfers to the WebSocket on success.
 * @param head - bytes already read after the upgrade headers.
 * @param state - bridge state.
 * @param deps - the acceptor plus the Host gateway accessor.
 */
export function handleMux(req, socket, head, state, deps) {
  const auth = authenticateRequest(req, state)
  if (auth.peer === undefined) {
    state.log('mux refused (' + auth.reason + ')')
    rejectUpgrade(socket, 401, auth.reason)
    return
  }
  try {
    deps.muxServer.handleUpgrade(req, socket, head, websocket => {
      serveMuxSocket(websocket, state, deps)
    })
  } catch (error) {
    state.log('mux upgrade failed: ' + (error instanceof Error ? error.message : String(error)))
    socket.destroy()
  }
}

/**
 * Serve one authenticated mux socket until it closes.
 *
 * Every logical stream keeps its own AbortController and its Host iterator, and
 * this connection is their only owner: a cancel frame ends that one stream, a
 * socket close ends all of them, so no Host iterator outlives its carrier.
 * @param socket - accepted WebSocket; frames are text JSON like /api/remote.mux.
 * @param state - bridge state, used for the policy decision and the log.
 * @param deps - Host gateway accessor.
 */
function serveMuxSocket(socket, state, deps) {
  /** @type {Map<string, { controller: AbortController, iterator: AsyncIterator<unknown> | undefined }>} */
  const streams = new Map()
  let writes = Promise.resolve()

  /**
   * Send one frame after every earlier frame, so downlink order follows the pump.
   * Awaiting the send callback is the whole backpressure story: the pump reads
   * the next Host item only after the previous frame left the socket, so one
   * connection never buffers more than one frame per stream.
   * @param message - the frame object.
   * @returns a promise settling when the frame was written.
   */
  const send = message => {
    const text = JSON.stringify(message)
    const delivery = writes.then(() => new Promise((resolve, reject) => {
      if (socket.readyState !== WebSocket.OPEN) {
        reject(new Error('bridge-down'))
        return
      }

      // ws forwards node's write callback verbatim, and that callback passes
      // `null` on success, so only a truthy error is a failure.
      socket.send(text, error => {
        if (error) reject(error)
        else resolve()
      })
    }))
    writes = delivery.catch(() => {})
    return delivery
  }

  /**
   * End exactly one logical stream: abort its controller and return its Host
   * iterator, so a method that ignores the signal still runs its cleanup.
   * @param active - the stream entry.
   * @param reason - cancellation reason recorded on the signal.
   */
  const stopStream = (active, reason) => {
    if (active.controller.signal.aborted) return
    active.controller.abort(reason)
    const iterator = active.iterator
    active.iterator = undefined
    if (iterator !== undefined) void Promise.resolve(iterator.return?.()).catch(() => {})
  }

  /**
   * Open one logical stream and forward its items until it ends or is cancelled.
   * @param streamId - client-chosen id this stream answers under.
   * @param endpoint - whitelisted <namespace>/<method>.
   * @param args - named wire arguments.
   * @param active - the stream entry this connection owns.
   */
  const pump = (streamId, endpoint, args, active) => {
    const p2pLog = message => {
    ctx.logger.info('wanwu-hulian: ' + message)
    // 联调可见性：同时写 stderr（web profile 的 stdout 日志会被 profile logger 吞掉）。
    if (process.env.DSH_WANWU_P2P_DEBUG === '1') process.stderr.write('[wanwu-p2p] ' + message + '\n')
  }
  void (async () => {
      let iterator
      let opened = false
      try {
        const gateway = deps.gateway
        if (gateway === undefined) {
          await send({ type: 'open-failed', streamId, error: { code: 'bridge-down', message: 'bridge gateway is unavailable' } })
          return
        }
        const slash = endpoint.indexOf('/')
        const source = await gateway.stream({
          // $events 没有斜杠：整串就是 namespace，method 为空（Host 侧只认 '$events'）。
          // 旧写法 slice(0, slash) 在 slash=-1 时得到 '$event/$events'，被上层判成非法端点。
          namespace: slash < 0 ? endpoint : endpoint.slice(0, slash),
          method: slash < 0 ? '' : endpoint.slice(slash + 1),
          args,
          signal: active.controller.signal,
        })
        iterator = source[Symbol.asyncIterator]()
        active.iterator = iterator
        opened = true
        while (!active.controller.signal.aborted) {
          const next = await iterator.next()
          if (next.done === true) break
          await send({ type: 'item', streamId, value: next.value })
        }
        if (active.controller.signal.aborted) return
        await send({ type: 'end', streamId, reason: 'completed' })
      } catch (error) {
        if (active.controller.signal.aborted) return
        const message = error instanceof Error ? error.message : String(error)
        state.log('stream ' + streamId + ' failed: ' + message)
        // Before the first item the stream never opened, so the client still
        // needs `open-failed`; afterwards the only honest frame is a failure end.
        const terminal = opened
          ? { type: 'end', streamId, reason: 'error', error: { code: 'upstream-error', message } }
          : { type: 'open-failed', streamId, error: { code: 'upstream-error', message } }
        await send(terminal).catch(() => {})
      } finally {
        if (active.iterator === iterator) {
          active.iterator = undefined
          if (active.controller.signal.aborted && iterator !== undefined) {
            await Promise.resolve(iterator.return?.()).catch(() => {})
          }
        }
        streams.delete(streamId)
      }
    })()
  }

  /**
   * Dispatch one client frame. `open` is the only frame that may start upstream
   * work; a refused endpoint answers `open-failed` without calling the gateway.
   * @param text - one complete text frame.
   */
  const receive = text => {
    const frame = JSON.parse(text)
    if (frame === null || typeof frame !== 'object' || Array.isArray(frame)) {
      socket.close(MUX_PROTOCOL_CLOSE, 'invalid Remote stream request')
      return
    }
    const streamId = frame.streamId
    if (typeof streamId !== 'string' || streamId.length === 0) {
      socket.close(MUX_PROTOCOL_CLOSE, 'invalid Remote stream request')
      return
    }
    switch (frame.type) {
      case 'open': {
        if (streams.has(streamId)) {
          socket.close(MUX_PROTOCOL_CLOSE, 'duplicate Remote stream id')
          return
        }
        const endpoint = frame.endpoint
        if (typeof endpoint !== 'string' || endpoint.length === 0) {
          void send({ type: 'open-failed', streamId, error: { code: 'bad-request', message: 'open needs an endpoint' } }).catch(() => {})
          return
        }
        const decision = decideEndpoint(endpoint, state.policy)
        if (!decision.allowed) {
          state.log('refused ' + endpoint + ' (' + decision.reason + ')')
          void send({
            type: 'open-failed',
            streamId,
            error: { code: 'forbidden', message: 'endpoint not allowed: ' + endpoint },
          }).catch(() => {})
          return
        }
        const payload = frame.payload
        const args = typeof payload === 'object' && payload !== null && typeof payload.args === 'object' && payload.args !== null
          ? payload.args
          : {}
        const active = { controller: new AbortController(), iterator: undefined }
        streams.set(streamId, active)
        pump(streamId, endpoint, args, active)
        return
      }
      case 'cancel': {
        const active = streams.get(streamId)
        if (active !== undefined) stopStream(active, new Error('Remote stream cancelled'))
        return
      }
      case 'end': {
        // The device half-closes its uplink; downstream items keep flowing.
        return
      }
      default: {
        socket.close(MUX_PROTOCOL_CLOSE, 'invalid Remote stream request')
      }
    }
  }

  socket.on('error', () => { socket.terminate() })
  socket.on('message', (data, isBinary) => {
    if (isBinary) {
      socket.close(MUX_CLOSE_BINARY, 'text messages required')
      return
    }
    try {
      const text = Array.isArray(data) ? Buffer.concat(data).toString('utf8') : Buffer.from(data).toString('utf8')
      receive(text)
    } catch {
      socket.close(MUX_PROTOCOL_CLOSE, 'invalid Remote stream request')
    }
  })
  const teardown = () => {
    for (const active of streams.values()) stopStream(active, new Error('Remote stream socket closed'))
    streams.clear()
  }
  socket.once('close', teardown)
  socket.once('error', teardown)
}

/**
 * Mount the bridge plugin.
 * @param ctx - plugin fiber context; requires an injected webServer.
 * @param config - bind address, port, TLS material, pairing switch, DSH home.
 */
export function apply(ctx, config) {
  const host = String(config.host ?? '')
  // TLS LAN bridge 与 P2P 数据面是**两个独立通道**：
  // 前者缺 host/TLS 就跳过（绝不明文暴露设备凭据），但不应该连带把 P2P 也关掉 ——
  // 真机上就是「只想开 P2P、不填 host」这一种配置。
  const bridgeReady = host.length > 0 && config.tlsCertFile && config.tlsKeyFile
  if (!bridgeReady) {
    ctx.logger.warn(
      'lan-bridge: TLS bridge not started (host=' + (host.length > 0 ? 'set' : 'empty')
      + ', tls=' + (config.tlsCertFile && config.tlsKeyFile ? 'set' : 'missing') + ')',
    )
  }
  // Deliberate pairing (code review 1.9.21, high #2). The bridge ships with
  // pairing SHUT: 'pairingEnabled: true' in a config file used to mean "any LAN
  // host may enrol itself", which is not a thing a user opts into knowingly.
  //
  // 'pairingEnabled: true' now only means "permit a short open window at start
  // up" — useful for an attended first-run — and even that window is bounded by
  // 'pairingWindowMs' (default 5 minutes, hard ceiling) and throttled per source
  // address. Operators who want pairing later call 'openPairingWindow'.
  const pairingGate = new PairingGate({
    windowMs: Number(config.pairingWindowMs ?? DEFAULT_PAIRING_WINDOW_MS),
  })
  if (bridgeReady && config.pairingEnabled === true) {
    pairingGate.openWindow({ durationMs: pairingGate.windowMs })
  }

  const home = typeof config.home === 'string' && config.home.length > 0
    ? config.home
    : join(process.env.USERPROFILE ?? '.', '.dsh')
  // ---- gateway 包装：typertGateway 的每次调用都必须显式带 peer ----
  //
  // 原版 `InvokeRemoteRequest` 要求 `peer: PeerScope`（packages/api/gateway/src/types.ts）。
  // 只传 {namespace, method, args} 会让 host 侧读 undefined 的 `signal` 而 1ms 失败
  // （真机实测 `Cannot read properties of undefined (reading 'signal')`）。
  // 这里给**所有** gateway 调用（LAN bridge 与 P2P）统一补一个 owner peer：
  // 授权本身仍由 bridge 自己的 ticket + policy 决定，owner principal 只是让 host 侧
  // 有一个合法的调用主体。
  const gatewayPeer = () => {
    try {
      const connection = ctx.get('connection')
      if (connection === undefined) return undefined
      return connection.createPeer({ principal: { kind: 'owner' } })
    } catch (error) {
      ctx.logger.warn('lan-bridge: createPeer failed: ' + String(error?.message ?? error))
      return undefined
    }
  }
  const gatewayFor = () => withPeerScope(ctx.get('typertGateway'), gatewayPeer())
  const paths = statePaths(home)
  const state = createBridgeState({
    paths,
    log: message => ctx.logger.info('lan-bridge: ' + message),
  })
  // **必须先加载 policy**：早先拆分 bridgeReady 后 `loadBridgeState` 的调用丢了，
  // `state.policy` 停留在 undefined —— 真机第一次 RPC 就 `Cannot read properties of
  // undefined (reading 'deny')`，而且异常穿过 async 边界把整个 DSH host 打挂。
  // 这里先给一个「全拒绝」的安全初值，再异步加载真实 policy；P2P 等它完成才启动。
  state.policy = { allow: [], deny: [] }
  const stateReady = loadBridgeState(state).then(
    () => {
      ctx.logger.info('lan-bridge: state loaded, policy allow='
        + String(state.policy.allow.length) + ' deny=' + String(state.policy.deny.length))
      return state
    },
    error => {
      // 加载失败也不能崩：保持「全拒绝」，并把原因写进日志。
      ctx.logger.warn('lan-bridge: loadBridgeState failed, RPC stays closed: ' + String(error?.message ?? error))
      return state
    },
  )

  // The bridge owns its own WebServer instance; the GUI's instance is untouched.
  //
  // The isolated instance is created first, then routes are registered inside
  // `inject`, which Cordis runs only after that instance's `webServer` service
  // exists. Registering before the bind resolves the name through isolation
  // fallback to the *parent* instance, which would publish bridge routes on the
  // GUI port while the TLS listener served nothing — measured on this machine.
  if (bridgeReady) {
    const bridgeScope = ctx.isolate('webServer')
    bridgeScope.plugin(WebServer, {
      host,
      port: Number(config.port ?? 53900),
      tls: { certFile: config.tlsCertFile, keyFile: config.tlsKeyFile },
    })
    bridgeScope.inject(['webServer'], scoped => {
      const server = scoped.webServer
      if (server === undefined) {
        ctx.logger.warn('lan-bridge: isolated listener unavailable; routes not mounted')
        return
      }
      const disposers = mountBridgeRoutes(server, state, {
        pairingGate,
        get gateway() { return gatewayFor() },
        get persistence() { return ctx.get('sessionPersistence') },
      })
      state.log('bound port ' + String(server.port) + ', routes mounted')
      scoped.effect(() => () => {
        for (const dispose of disposers) dispose()
      }, 'lan-bridge: route disposers')
    })

    // One handle for the GUI/settings surface to open a window on demand.
    // The phone must type a one-time code shown **here**: the surface reads
    // 'currentCode()' while a window is open and renders it next to the settings row.
    // The code is minted per window and consumed by the first successful pairing.
    const announce = () => {
      const code = pairingGate.currentCode()
      if (code === undefined) {
        ctx.logger.info('lan-bridge: pairing closed')
        return
      }
      // Logged, not just held in memory: the operator has to read it onto the phone.
      ctx.logger.info('lan-bridge: pairing open, code ' + code
        + ' (one-time, single use, expires in '
        + String(Math.max(0, Math.round((pairingGate.openUntil - Date.now()) / 1000)))
        + ' s)')
    }
    const gatedPairing = {
      openWindow: options => {
        const until = pairingGate.openWindow(options)
        announce()
        return until
      },
      closeWindow: () => {
        pairingGate.closeWindow()
        announce()
      },
    }
    ctx.set('lanBridgePairing', {
      ...gatedPairing,
      isOpen: () => pairingGate.isOpen(),
      currentCode: () => pairingGate.currentCode(),
    })
    ctx.logger.info('lan-bridge: listener on ' + host + ':' + String(config.port ?? 53900)
      + (pairingGate.isOpen() ? ' (pairing open for this window)' : ' (pairing closed)'))
    if (pairingGate.isOpen()) announce()
  }

  // ---- 实验性 P2P 数据面（默认全关：p2pEnabled 不显式为 true 时一个字节都不动）----
  // policy 没就绪之前不建 P2P 会话（否则第一帧 RPC 就会撞上未定义的 policy）。
  void stateReady.then(() => {
    const p2p = startP2pIfConfigured(ctx, config, state, gatewayFor)
    if (p2p === null) return
    // Cordis 只允许为已声明 provide 的服务名赋值；本插件没有把 P2P 句柄注册成
    // 跨包服务（避免和其它 bundle 冲突），所以只做本地 cleanup。
    scopedCleanup(ctx, p2p)
  })
}

/// 拆掉 P2P 会话（插件 dispose 时调用）。
function scopedCleanup(ctx, p2p) {
  try {
    ctx.effect(() => () => { try { p2p.close() } catch {} }, 'wanwu-hulian: p2p dispose')
  } catch (error) {
    ctx.logger?.warn?.('wanwu-hulian: p2p dispose hook unavailable: ' + String(error))
  }
}

/// 按配置启动 P2P。
///
/// 配置（全部可选，缺省即关闭）：
///   p2pEnabled      布尔，**必须是 true** 才启动（默认关闭）
///   p2pBrokerUrl    信令服务地址（如 http://203.0.113.10:7443）
///   p2pStun         'host:port' 形式的 STUN（可选，缺省不查 STUN）
///   p2pPeerId       本端 id（默认 'wanwu-pc'）
///   p2pPhonePeerId  手机端 id（默认 'android-phone'），用于从 broker 取候选
///   p2pPsk          预共享密钥（32 字节 hex 或任意字符串，二者都必须由扫码配对产生）
///   p2pPeerPort     本端 UDP 端口（可选，默认随机）
///   p2pPhoneLanIp   **仅测试用**：手机候选里只有回环/模拟器地址时，补一个手机局域网
///                   候选让 PC 先发 knock（默认空 = 不启用，不写死任何 IP）。
///
/// @returns P2pSession 或 null（未启用/配置不全）。
function startP2pIfConfigured(ctx, config, state, gatewayFor = () => undefined) {
  if (config.p2pEnabled !== true) return null
  const brokerUrl = typeof config.p2pBrokerUrl === 'string' ? config.p2pBrokerUrl : ''
  const psk = typeof config.p2pPsk === 'string' ? config.p2pPsk : ''
  if (brokerUrl.length === 0 || psk.length === 0) {
    ctx.logger.warn('wanwu-hulian: p2p enabled but brokerUrl/psk missing; not started')
    return null
  }
  const phonePeerId = typeof config.p2pPhonePeerId === 'string' && config.p2pPhonePeerId.length > 0
    ? config.p2pPhonePeerId
    : 'android-phone'
  const stun = typeof config.p2pStun === 'string' && config.p2pStun.length > 0
    ? { host: config.p2pStun.split(':')[0], port: Number(config.p2pStun.split(':')[1] ?? 3478) }
    : undefined
  const session = new P2pSession({
    peerId: typeof config.p2pPeerId === 'string' && config.p2pPeerId.length > 0 ? config.p2pPeerId : 'wanwu-pc',
    brokerUrl,
    stunServer: stun,
    psk,
    bindPort: Number(config.p2pPeerPort ?? 0),
    policy: state.policy,   // 必须沿用 policy.json 的 allow/deny（见下方注释）
    getGateway: () => gatewayFor(),
    log: message => {
      ctx.logger.info('wanwu-hulian: ' + message)
      // 联调可见性：同时写 stderr（`dsh --profile lab` 的 stdout 日志被 profile logger 吞掉）。
      if (process.env.DSH_WANWU_P2P_DEBUG === '1') process.stderr.write('[wanwu-p2p] ' + message + '\n')
    },
  })
  const p2pLog = message => {
    ctx.logger.info('wanwu-hulian: ' + message)
    if (process.env.DSH_WANWU_P2P_DEBUG === '1') process.stderr.write('[wanwu-p2p] ' + message + '\n')
  }
  void (async () => {
    try {
      p2pLog('step: open() start')
      await session.open()
      p2pLog('step: open() done, candidates=' + JSON.stringify(session.candidates))
      p2pLog('step: registerPeer() start')
      await registerPeer(brokerUrl, { peerId: session.peerId, candidates: session.candidates, token: '' })
      p2pLog('step: registerPeer() done')
      // 手机可能比电脑晚启动：**轮询**（不是 fetch 一次），带总超时与周期日志。
      p2pLog('step: waitPeerCandidates() start')
      const phoneCandidates = await waitPeerCandidates({
        brokerUrl,
        peerId: phonePeerId,
        timeoutMs: Number(config.p2pWaitPeerTimeoutMs ?? 600_000),
        intervalMs: Number(config.p2pWaitPeerIntervalMs ?? 1_000),
        log: message => p2pLog(message),  // stderr 可见（DSH_WANWU_P2P_DEBUG=1）
        isCancelled: () => session.closed,
      })
      if (phoneCandidates === null) {
        ctx.logger.warn('wanwu-hulian: 等不到对端候选，P2P 未建立')
        return
      }
      // 仅测试：把手机候选换成/补上显式给定的局域网地址，让 PC 先发 knock。
      const lanIp = typeof config.p2pPhoneLanIp === 'string' ? config.p2pPhoneLanIp.trim() : ''
      let toPunch = phoneCandidates
      if (lanIp.length > 0) {
        const port0 = phoneCandidates.find(c => c && typeof c.port === 'number')?.port
        if (typeof port0 === 'number') {
          toPunch = [{ ip: lanIp, port: port0, type: 'host' }]
          p2pLog('[test-only] punching phone LAN candidate ' + lanIp + ':' + String(port0))
        }
      }
      p2pLog('step: punch() start')
      await session.punch(toPunch)
      p2pLog('step: punch() done')
      // 立刻启动握手：手机端 phone 的 start() 是空操作（从不先发 hello），只会回应我们的
      // hello；所以等对端先发一定互等。hello 会**同时**发到 prflx 来源与全部候选
      // （见 session.handshakeTargets），因此不再依赖 peerAddr 猜一个。
      session.startHandshake()
      p2pLog('step: startHandshake() called (multi-target hello)')
    } catch (error) {
      ctx.logger.warn('wanwu-hulian: p2p start failed: ' + String(error))
    }
  })()
  return session
}

// No default export: the Loader prefers `.default` and would then lose the
// sibling `name`/`inject` this plugin declares (docs/postmortem/0001).
