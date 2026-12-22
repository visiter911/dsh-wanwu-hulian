// src/p2p/index.js — 万物互联 P2P 数据面（实验性）对外入口。
export { P2pSession } from './session.js'
export { P2pApp, P2P_RPC_TIMEOUT_MS } from './transport.js'
export { ReliableChannel, RELIABLE_MTU, RELIABLE_MAX_MESSAGE_BYTES, encodeFrame, decodeFrame } from './reliable.js'
export { deriveKeys, hkdf, macPc, macPhone, sealFrame, openFrame, INFO } from './crypto.js'
export { createHandshake, HS_PREFIX, HS_TIMEOUT_MS } from './handshake.js'
export { registerPeer, fetchPeer } from './signaling.js'
export { waitPeerCandidates } from './wait-peer.js'
export { stunQuery } from './stun.js'
