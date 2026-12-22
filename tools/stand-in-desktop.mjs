/**
 * Stand-in desktop for phone-side testing while the real DSH cannot restart.
 *
 * Boots the real bridge plugin inside a real Cordis context over real TLS, pairs
 * one device, and prints the device id + ticket the phone should be configured
 * with. Imports land in a stub persistence that logs what a real Host would store.
 *
 * Usage: node tools/stand-in-desktop.mjs <port> <tlsDir> <deviceId> [--no-self-pair]
 *
 * With --no-self-pair the script stops after mounting the routes: it serves
 * /bridge/pair and /bridge/auth but never pairs a device itself, so the phone
 * kernel under test does its own pairing and its own ticket exchange. That is
 * the only way a probe can prove the phone half of the contract.
 */

import { mkdtemp, mkdir, readFile, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { pathToFileURL } from 'node:url'
import { Agent, request as httpsRequest } from 'node:https'

// --no-self-pair may appear anywhere after the script name; it is stripped
// before the positional arguments are read so the old three-argument form keeps
// working unchanged.
const noSelfPair = process.argv.includes('--no-self-pair')
const positional = process.argv.slice(2).filter(a => !a.startsWith('--'))
const port = Number(positional[0] ?? 18600)
const tlsDir = positional[1] ?? join(await mkdtemp(join(tmpdir(), 'standdesk-')), 'tls')
const deviceId = positional[2] ?? 'emulator-phone'

const DSH_INSTALL = process.env.DSH_INSTALL_DIR
  ?? join(process.env.LOCALAPPDATA ?? join(process.env.USERPROFILE ?? '.', 'AppData', 'Local'), 'Programs', 'DeepSeek Harness', 'resources', 'app', 'dsh')
const M = DSH_INSTALL + '/node_modules'
const BRIDGE = process.env.DSH_REPO_DIR
  ? join(process.env.DSH_REPO_DIR, 'lan-bridge')
  : new URL('..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')
const load = s => import(pathToFileURL(M + s).href)
const loadBridge = p => import(pathToFileURL(BRIDGE + p).href)

const { Context } = await load('/@deepseek-ai/cordis/lib/index.js')
const WebServer = (await load('/@deepseek-ai/dsh-host-webserver/lib/index.js')).default
const bridge = await loadBridge('/index.js')
const identity = await loadBridge('/src/identity.js')

await mkdir(tlsDir, { recursive: true })
await writeFile(join(tlsDir, 'o.cnf'), [
  '[req]', 'distinguished_name = dn', 'x509_extensions = v3', 'prompt = no', '',
  '[dn]', 'CN = dsh-lan-bridge', '',
  '[v3]', 'basicConstraints = critical,CA:FALSE',
  'keyUsage = critical,digitalSignature,keyEncipherment',
  'subjectAltName = DNS:localhost,IP:127.0.0.1', '',
].join('\n'), 'utf8')
spawnSync('C:/Program Files/Git/usr/bin/openssl.exe', [
  'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
  '-keyout', join(tlsDir, 'key.pem'), '-out', join(tlsDir, 'cert.pem'),
  '-days', '30', '-config', join(tlsDir, 'o.cnf'),
])

const imported = []
const ctx = new Context()
await ctx.plugin(WebServer, { host: '127.0.0.1', port: 0 }).await()
ctx.provide('typertGateway', {
  async invoke({ namespace, method }) {
    console.log('[gateway] ' + namespace + '/' + method)
    return { items: [{ sessionId: 'desktop-1', title: 'desk' }], total: 1 }
  },
  async stream() { return (async function* () { yield { n: 1 } })() },
})
ctx.provide('sessionPersistence', {
  async create(header) {
    imported.push(header.id)
    console.log('[persistence] create ' + header.id + ' cwd=' + header.cwd)
    const store = { events: [] }
    return {
      async append(events) { store.events.push(...events) },
      async flush() { console.log('[persistence] flushed ' + String(store.events.length) + ' events') },
      async close() {},
    }
  },
})

const home = await mkdtemp(join(tmpdir(), 'standdesk-home-'))
const fiber = ctx.plugin(bridge, {
  host: '127.0.0.1', port,
  tlsCertFile: join(tlsDir, 'cert.pem'), tlsKeyFile: join(tlsDir, 'key.pem'),
  pairingEnabled: true, home,
})
await fiber.await?.()
await new Promise(r => setTimeout(r, 400))

const agent = new Agent({ ca: await readFile(join(tlsDir, 'cert.pem')) })
const call = (path, body, headers = {}) => new Promise((resolve, reject) => {
  const data = Buffer.from(JSON.stringify(body), 'utf8')
  const req = httpsRequest({
    host: '127.0.0.1', port, path, method: 'POST', agent,
    headers: { 'content-type': 'application/json', 'content-length': String(data.length), ...headers },
  }, res => {
    const chunks = []
    res.on('data', c => chunks.push(c))
    res.on('end', () => {
      let json
      try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch { json = undefined }
      resolve({ status: res.statusCode, json })
    })
  })
  req.on('error', reject)
  req.end(data)
})

if (noSelfPair) {
  // No device of our own: the phone pairs itself against these two routes.
  // Printing the CA path keeps the probe's invocation line unchanged.
  console.log('=== phone settings ===')
  console.log('host        : 127.0.0.1')
  console.log('port        : ' + String(port))
  console.log('server_name : localhost')
  console.log('ca_file     : <push ' + join(tlsDir, 'cert.pem') + ' to /data/local/tmp/bridge_pair_ca.pem>')
  console.log('=== ready (--no-self-pair: /bridge/pair + /bridge/auth only) ===')
} else {
  const device = identity.generateDeviceKeyPair()
  const paired = await call('/bridge/pair', { deviceId, pubKey: device.publicKeyText, name: 'Emulator' })
  const challenge = await call('/bridge/auth', { deviceId })
  const signature = identity.signNonce(challenge.json.nonce, device.privateKey)
  const authed = await call('/bridge/auth', { deviceId, nonce: challenge.json.nonce, signature })

  console.log('=== phone settings ===')
  console.log('host        : 127.0.0.1')
  console.log('port        : ' + String(port))
  console.log('device_id   : ' + deviceId)
  console.log('ticket      : ' + authed.json.ticket)
  console.log('server_name : localhost')
  console.log('ca_file     : <push ' + join(tlsDir, 'cert.pem') + ' to /data/local/tmp/bridge-ca.pem>')
  console.log('=== ready (pairing ' + String(paired.status) + ', auth ' + String(authed.status) + ') ===')
}

process.on('SIGTERM', async () => { await fiber?.dispose?.(); await ctx.fiber.dispose(); process.exit(0) })
setInterval(() => {}, 1 << 30)
