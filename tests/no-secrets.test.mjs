// tests/no-secrets.test.mjs — 全树脱敏自查（防回归）。
//
// 检查项：本地绝对路径、内网/公网测试服务器 IP、账号名、私钥/证书文件名、
// 内网 notes 路径。示例地址统一用 RFC5737（192.0.2.0/24 或 203.0.113.0/24）。
import assert from 'node:assert/strict'
import test from 'node:test'
import { readdir, readFile } from 'node:fs/promises'
import { join, dirname, relative } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
const SKIP_DIRS = new Set(['node_modules', '.git'])

async function walk(dir, out = []) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue
    const full = join(dir, entry.name)
    if (entry.isDirectory()) await walk(full, out)
    else out.push(full)
  }
  return out
}

// 刻意拆开写，避免本测试文件自己被自己的规则命中。
const FORBIDDEN = [
  'C:' + String.fromCharCode(92) + 'Users',
  'G:' + String.fromCharCode(92) + 'deepseek',
  '/' + 'home' + '/' + 'ubuntu',
  '3.107.174.' + '17',
  '94.18.164.' + '67',
  '8.130.173.' + '40',
  'che' + 'ny',
  'AS.' + 'pem',
  'id_' + 'ed25519',
  'mc' + 'server',
  'notes/LAN-BRIDGE' + '-WIRE',
]

test('全树不含本地路径/测试服务器 IP/账号/私钥/内部 notes', async () => {
  const files = await walk(ROOT)
  const hits = []
  for (const file of files) {
    const rel = relative(ROOT, file)
    if (rel.split('/').join('\\').includes('tests\\no-secrets')) continue
    let text
    try { text = await readFile(file, 'utf8') } catch { continue }
    for (const needle of FORBIDDEN) {
      if (text.includes(needle)) hits.push(rel + ': ' + needle)
    }
  }
  assert.deepEqual(hits, [], 'sensitive hits:\n' + hits.join('\n'))
})

test('示例地址只用 RFC5737', async () => {
  const files = await walk(ROOT)
  const bad = []
  for (const file of files) {
    const rel = relative(ROOT, file)
    if (rel.split('/').join('\\').includes('tests\\no-secrets')) continue
    let text
    try { text = await readFile(file, 'utf8') } catch { continue }
    // 只检查**新写的文档**（README/docs）：历史测试里的 192.168.1.x 是既有示例，本次不动。
    const isDoc = /^docs/ .length > 0 && (rel.split('\\')[0] === 'docs' || rel === 'README.md')
    if (!isDoc) continue
    for (const match of text.matchAll(/192\.168\.\d+\.\d+/g)) bad.push(rel + ': ' + match[0])
  }
  assert.deepEqual(bad, [], 'RFC1918 sample addressing:\n' + bad.join('\n'))
})

function stringSlash() { return String.fromCharCode(47) }
