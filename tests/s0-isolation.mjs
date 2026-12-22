/**
 * S0 verification: an isolated second WebServer binds its own port and owns
 * routes the main listener cannot see.
 *
 * This is the premise of the dedicated channel in LAN-BRIDGE-WIRE.md: the GUI
 * listener keeps its loopback bind and browser Cookie, while the bridge lives
 * on its own address with only /bridge/* registered.
 */

import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { pathToFileURL } from 'node:url'

// 桌面版 DSH 的安装目录：由环境变量 DSH_INSTALL_DIR 指定，缺省按 Windows 常见位置拼。
// （开源脱敏：原先硬编码了作者本机的 C:/Users/<name>/AppData/... 路径。）
const DSH_INSTALL = process.env.DSH_INSTALL_DIR
  ?? join(process.env.LOCALAPPDATA ?? join(process.env.USERPROFILE ?? '.', 'AppData', 'Local'), 'Programs', 'DeepSeek Harness', 'resources', 'app', 'dsh')
const DSH_MODULES = DSH_INSTALL + '/node_modules'

async function load(specifier) {
  return import(pathToFileURL(DSH_MODULES + specifier).href)
}

let failures = 0
function check(condition, what) {
  if (condition) {
    console.log('  ok  ' + what)
  } else {
    failures += 1
    console.log('  FAIL ' + what)
  }
}

const { Context } = await load('/@deepseek-ai/cordis/lib/index.js')
const WebServer = (await load('/@deepseek-ai/dsh-host-webserver/lib/index.js')).default

const ctx = new Context()
const bridgeScope = ctx.isolate('webServer')

await ctx.plugin(WebServer, { host: '127.0.0.1', port: 0 }).await()
await bridgeScope.plugin(WebServer, { host: '127.0.0.1', port: 0 }).await()

const guiPort = ctx.webServer.port
const bridgePort = bridgeScope.webServer.port
console.log('gui port=' + guiPort + '  bridge port=' + bridgePort)

check(bridgePort > 0 && guiPort > 0, '两个实例各自绑定到端口')
check(bridgePort !== guiPort, '桥接端口与 GUI 端口不同')

const dispose = bridgeScope.webServer.register({
  kind: 'exact',
  path: '/probe',
  auth: 'anonymous',
  handler(_req, res) { res.end('bridge-ok') },
})

const onBridge = await fetch('http://127.0.0.1:' + String(bridgePort) + '/probe')
check(onBridge.status === 200, '桥接实例上 GET /probe 返回 200')
check((await onBridge.text()) === 'bridge-ok', '桥接实例返回自己的处理器内容')

const onGui = await fetch('http://127.0.0.1:' + String(guiPort) + '/probe')
check(onGui.status === 404, 'GUI 实例上看不到桥接路由（404）')

dispose()
const afterDispose = await fetch('http://127.0.0.1:' + String(bridgePort) + '/probe')
check(afterDispose.status === 404, 'dispose 后桥接路由被移除')

await ctx.fiber.dispose()
check(true, '两个实例都能干净销毁')

console.log(failures === 0 ? 'PASS' : 'FAIL ' + String(failures))
if (failures !== 0) process.exitCode = 1
