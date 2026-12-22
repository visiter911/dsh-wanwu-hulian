#!/usr/bin/env node
/**
 * Link the desktop app's @deepseek-ai packages into this package's node_modules
 * so the verification suites can boot a real WebServer.
 *
 * A symlink needs elevation on Windows, so this uses a directory junction,
 * which does not. The link is git-ignored: it is a local test fixture, not a
 * dependency declaration.
 *
 * @module dsh-lan-bridge/tools/link-deps
 */

import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const DSH_INSTALL = process.env.DSH_INSTALL_DIR
  ?? join(process.env.LOCALAPPDATA ?? join(process.env.USERPROFILE ?? '.', 'AppData', 'Local'), 'Programs', 'DeepSeek Harness', 'resources', 'app', 'dsh')
const SOURCE = DSH_INSTALL + '/node_modules'
const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..')
const target = join(root, 'node_modules')

/** Junction one package or scope directory. */
function junction(name) {
  const link = join(target, name)
  if (existsSync(link)) return
  const source = join(SOURCE, name)
  if (!existsSync(source)) {
    console.log('skip ' + name + ': not installed in the desktop app')
    return
  }
  const result = spawnSync('cmd', ['/c', 'mklink', '/J', link, source], { encoding: 'utf8' })
  if (result.status !== 0) throw new Error('link-deps: junction failed for ' + name + ': ' + (result.stderr ?? ''))
  console.log('linked ' + name)
}

mkdirSync(target, { recursive: true })
for (const name of ['@deepseek-ai', 'compression', 'ipaddr.js', 'negotiator', 'ws', 'schemastery']) {
  junction(name)
}
console.log('done: run node tools/run-tests.mjs')
