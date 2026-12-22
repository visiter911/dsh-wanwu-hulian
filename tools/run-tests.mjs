#!/usr/bin/env node
/**
 * Run every bridge verification suite in order and report one PASS/FAIL line
 * per suite. Node has no test-runner dependency here: each suite is a plain
 * script that prints its own checks and sets a non-zero exit code on failure.
 *
 * The suites need the desktop app's @deepseek-ai packages, linked by
 * tools/link-deps.mjs; they skip the ones that need a link when it is absent.
 *
 * @module dsh-lan-bridge/tools/run-tests
 */

import { spawnSync } from 'node:child_process'
import { readdirSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..')
const suites = readdirSync(join(root, 'tests'))
  .filter(name => name.endsWith('.mjs'))
  .sort()

let failed = 0
for (const suite of suites) {
  const result = spawnSync(process.execPath, [join(root, 'tests', suite)], { encoding: 'utf8' })
  const ok = result.status === 0
  if (!ok) failed += 1
  console.log((ok ? 'PASS ' : 'FAIL ') + suite)
  if (!ok) {
    const detail = (result.stdout ?? '') + (result.stderr ?? '')
    for (const line of detail.split('\n')) if (line.includes('FAIL') || line.includes('Error')) console.log('      ' + line.trim())
  }
}

console.log(String(suites.length - failed) + '/' + String(suites.length) + ' suites passed')
if (failed !== 0) process.exitCode = 1
