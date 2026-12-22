/**
 * S2 verification: the plugin's own `apply` mounts a working listener beside a
 * live GUI listener.
 *
 * Every other suite calls `mountBridgeRoutes` directly with an already-booted
 * server. That proves the routes but not the plugin: `apply` declares
 * `inject: ['webServer']`, isolates a second instance, waits for its socket, and
 * registers the routes there. Cordis only loads a plugin once its injected
 * services exist, so this suite boots the root WebServer first — the desktop
 * app's arrangement — and then measures what the bridge added.
 */

import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { Agent, request as httpsRequest } from 'node:https'
import { request as httpRequest } from 'node:http'
import { pathToFileURL } from 'node:url'

/** 测试内的明文请求器：GUI 监听器没有 TLS。 */
function requireHttp() { return { request: httpRequest } }

// 桌面版 DSH 的安装目录：由环境变量 DSH_INSTALL_DIR 指定，缺省按 Windows 常见位置拼。
// （开源脱敏：原先硬编码了作者本机的 C:/Users/<name>/AppData/... 路径。）
const DSH_INSTALL = process.env.DSH_INSTALL_DIR
  ?? join(process.env.LOCALAPPDATA ?? join(process.env.USERPROFILE ?? '.', 'AppData', 'Local'), 'Programs', 'DeepSeek Harness', 'resources', 'app', 'dsh')
const DSH_MODULES = DSH_INSTALL + '/node_modules'
const BRIDGE = process.env.DSH_REPO_DIR
  ? join(process.env.DSH_REPO_DIR, 'lan-bridge')
  : new URL('..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')
const load = name => import(pathToFileURL(DSH_MODULES + name).href)
const loadBridge = path => import(pathToFileURL(BRIDGE + path).href)

let failures = 0
function check(condition, what) {
  if (condition) console.log('  ok  ' + what)
  else { failures += 1; console.log('  FAIL ' + what) }
}

const bridge = await loadBridge('/index.js')
const { Context } = await load('/@deepseek-ai/cordis/lib/index.js')
const WebServer = (await load('/@deepseek-ai/dsh-host-webserver/lib/index.js')).default

const home = await mkdtemp(join(tmpdir(), 'lan-bridge-apply-'))
const tlsDir = join(home, 'tls')
await mkdir(tlsDir, { recursive: true })
await writeFile(join(home, 'openssl.cnf'), [
  '[req]', 'distinguished_name = dn', 'x509_extensions = v3', 'prompt = no', '',
  '[dn]', 'CN = dsh-lan-bridge', '',
  '[v3]', 'basicConstraints = critical,CA:FALSE',
  'keyUsage = critical,digitalSignature,keyEncipherment',
  'subjectAltName = IP:127.0.0.1', '',
].join('\n'), 'utf8')
const gen = spawnSync('C:/Program Files/Git/usr/bin/openssl.exe', [
  'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
  '-keyout', join(tlsDir, 'key.pem'), '-out', join(tlsDir, 'cert.pem'),
  '-days', '30', '-config', join(home, 'openssl.cnf'),
], { encoding: 'utf8' })
check(gen.status === 0, '测试证书已生成')

const ctx = new Context()

// 1) GUI 监听器先起来：这既是 inject 的前置条件，也是隔离的对照对象。
await ctx.plugin(WebServer, { host: '127.0.0.1', port: 0 }).await()
const guiPort = ctx.webServer.port
check(guiPort > 0, 'GUI 监听器已绑定端口 ' + String(guiPort))

// 2) 桥接插件通过 Cordis 正常装载（inject webServer 现在满足）。
const bridgePort = 54000 + Math.floor(Math.random() * 400)
let fiber
try {
  fiber = ctx.plugin(bridge, {
    host: '127.0.0.1',
    port: bridgePort,
    tlsCertFile: join(tlsDir, 'cert.pem'),
    tlsKeyFile: join(tlsDir, 'key.pem'),
    pairingEnabled: true,
    home,
  })
  await fiber.await?.()
  check(true, 'apply() 在 Cordis 下装载完成且未抛错')
} catch (error) {
  check(false, 'apply() 抛错: ' + (error instanceof Error ? error.message : String(error)))
}

// 隔离实例完成 listen 后才拿得到 socket；给绑定留一段窗口。
const agent = new Agent({ ca: await readFile(join(tlsDir, 'cert.pem')) })
const call = (port, path, body, headers = {}) => new Promise((resolve, reject) => {
  const data = Buffer.from(body, 'utf8')
  const req = httpsRequest({
    host: '127.0.0.1', port, path, method: 'POST', agent,
    headers: { 'content-type': 'application/json', 'content-length': String(data.length), ...headers },
  }, res => {
    const chunks = []
    res.on('data', chunk => chunks.push(chunk))
    res.on('end', () => {
      let json
      try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch { json = undefined }
      resolve({ status: res.statusCode, json })
    })
  })
  req.on('error', reject)
  req.end(data)
})

let reachable = false
for (let attempt = 0; attempt < 60 && !reachable; attempt += 1) {
  await new Promise(resolve => setTimeout(resolve, 50))
  try {
    await call(bridgePort, '/bridge/pair', '{}')
    reachable = true
  } catch {
    // 监听未就绪或尚未绑定该端口
  }
}
check(reachable, '桥接监听器在配置端口 ' + String(bridgePort) + ' 上可达')

const emptyPair = await call(bridgePort, '/bridge/pair', '{}')
console.log('    /bridge/pair status=' + String(emptyPair.status) + ' body=' + JSON.stringify(emptyPair.json))
check(emptyPair.status === 400, '/bridge/pair 已挂载（空体回 400）')

const auth = await call(bridgePort, '/bridge/auth', '{"deviceId":"ghost"}')
check(auth.status === 403 && auth.json?.error === 'unknown-device', '/bridge/auth 拒绝未知设备')

const rpc = await call(bridgePort, '/bridge/rpc', '{"endpoint":"session/list"}')
check(rpc.status === 401, '/bridge/rpc 要求 ticket')

const muxUnary = await call(bridgePort, '/api/session/list', '{}')
check(muxUnary.status === 404, '桥接地址上没有 /api/* 通用端点（404）')

// GUI 实例上不应出现桥接路由。GUI 监听器是明文 HTTP，不能复用 TLS agent。
const plainCall = (port, path, body) => new Promise((resolve, reject) => {
  const { request } = requireHttp()
  const data = Buffer.from(body, 'utf8')
  const req = request({
    host: '127.0.0.1', port, path, method: 'POST',
    headers: { 'content-type': 'application/json', 'content-length': String(data.length) },
  }, res => {
    res.resume()
    res.on('end', () => resolve({ status: res.statusCode }))
  })
  req.on('error', reject)
  req.end(data)
})
const onGui = await plainCall(guiPort, '/bridge/pair', '{}')
check(onGui.status === 404, 'GUI 监听器上看不到 /bridge/pair（404）')

check(bridgePort !== guiPort, '桥接端口与 GUI 端口不同')

await fiber?.dispose?.()
await ctx.fiber.dispose()
await rm(home, { recursive: true, force: true })
console.log(failures === 0 ? 'PASS' : 'FAIL ' + String(failures))
if (failures !== 0) process.exitCode = 1
