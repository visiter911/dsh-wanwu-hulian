#!/usr/bin/env node
/**
 * Generate the bridge's self-signed TLS material.
 *
 * `openssl` from Git for Windows is the only usable certificate builder on this
 * machine (Node has no certificate constructor and the desktop app ships no
 * ASN.1 library), so this script shells out to it with an explicit config that
 * pins the SANs the phone will dial and marks the certificate as a CA for itself.
 *
 * The phone pins this certificate on first pairing, so a self-signed leaf is
 * sufficient and no public authority is involved.
 *
 * @module dsh-lan-bridge/tools/make-cert
 */

import { spawnSync } from 'node:child_process'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

/** Git for Windows ships the only openssl on this machine. */
const OPENSSL_CANDIDATES = [
  'C:/Program Files/Git/usr/bin/openssl.exe',
  'C:/Program Files/Git/mingw64/bin/openssl.exe',
  'openssl',
]

/** @returns the openssl executable that answered. */
function findOpenSSL() {
  for (const candidate of OPENSSL_CANDIDATES) {
    const probe = spawnSync(candidate, ['version'], { encoding: 'utf8' })
    if (probe.status === 0) return candidate
  }
  throw new Error('make-cert: no openssl found; install Git for Windows or set OPENSSL_BIN')
}

/**
 * Build one self-signed certificate and key.
 * @param options - output directory, DNS names, IPv4 SANs, validity days.
 * @returns absolute paths of the written files.
 */
export async function buildSelfSignedCertificate(options) {
  const { outDir, dnsNames = [], ipAddresses = [], days = 1825 } = options
  const openssl = findOpenSSL()
  const configPath = join(outDir, 'openssl.cnf')
  const certPath = join(outDir, 'cert.pem')
  const keyPath = join(outDir, 'key.pem')

  // subjectAltName must reference an section: the inline `DNS.1 = name` form is
  // rejected by openssl's config parser ("missing value").
  const altNames = []
  let index = 1
  for (const dns of dnsNames) {
    altNames.push('DNS.' + String(index) + ' = ' + dns)
    index += 1
  }
  for (const ip of ipAddresses) altNames.push('IP.' + String(index++) + ' = ' + ip)

  const sanValue = altNames.length === 0 ? 'DNS:dsh-lan-bridge' : '@alt_names'
  const config = [
    '[req]',
    'distinguished_name = dn',
    'x509_extensions = v3_ext',
    'prompt = no',
    '',
    '[dn]',
    'CN = dsh-lan-bridge',
    '',
    '[v3_ext]',
    'basicConstraints = critical,CA:FALSE',
    'keyUsage = critical,digitalSignature,keyEncipherment',
    'extendedKeyUsage = serverAuth',
    'subjectAltName = ' + sanValue,
    '',
    ...(altNames.length === 0 ? [] : ['[alt_names]', ...altNames, '']),
  ].join('\n')

  await mkdir(outDir, { recursive: true })
  await writeFile(configPath, config, 'utf8')

  const result = spawnSync(openssl, [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath,
    '-days', String(days), '-config', configPath,
  ], { encoding: 'utf8' })

  if (result.status !== 0) {
    throw new Error('make-cert: openssl failed: ' + (result.stderr ?? '') + (result.stdout ?? ''))
  }

  return { certPath, keyPath, configPath }
}

/** Entry point: `node tools/make-cert.mjs <outDir> [lanIp]`. */
if (import.meta.filename === process.argv[1]) {
  const outDir = process.argv[2] ?? '.lan-bridge-tls'
  const ip = process.argv[3]
  const built = await buildSelfSignedCertificate({
    outDir,
    dnsNames: ['dsh-lan-bridge', 'localhost'],
    ipAddresses: ip === undefined ? [] : [ip],
  })
  console.log('wrote ' + built.certPath)
  console.log('wrote ' + built.keyPath)
}
