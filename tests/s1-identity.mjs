/** S1 verification: device keys, nonce signatures, and ticket freshness. */

import {
  createNonce, createTicketSecret, decodeRawPublicKey, encodeRawPublicKey,
  generateDeviceKeyPair, issueTicket, signNonce, validateTicket, verifyNonceSignature,
} from '../src/identity.js'

let failures = 0
function check(condition, what) {
  if (condition) console.log('  ok  ' + what)
  else { failures += 1; console.log('  FAIL ' + what) }
}

const device = generateDeviceKeyPair()
check(device.publicKeyText.length > 0, '生成设备密钥对')
check(decodeRawPublicKey(device.publicKeyText) !== undefined, '公钥可往返解码')
check(encodeRawPublicKey(decodeRawPublicKey(device.publicKeyText)) === device.publicKeyText, 'raw 公钥编码稳定')

const nonce = createNonce()
const sig = signNonce(nonce, device.privateKey)
check(verifyNonceSignature(nonce, sig, device.publicKeyText) === true, '正确签名通过校验')

const otherNonce = createNonce()
check(verifyNonceSignature(otherNonce, sig, device.publicKeyText) === false, '换 nonce 后签名失效')

const otherDevice = generateDeviceKeyPair()
check(verifyNonceSignature(nonce, sig, otherDevice.publicKeyText) === false, '换公钥后签名失效')

check(verifyNonceSignature(nonce, 'AAAA', device.publicKeyText) === false, '垃圾签名被拒')
check(verifyNonceSignature(nonce, sig, 'not-base64!!') === false, '垃圾公钥被拒')
check(verifyNonceSignature(nonce, sig, Buffer.from('x'.repeat(32)).toString('base64')) === false, '长度对但非公钥被拒')

const secret = createTicketSecret()
const now = Date.now()
const ticket = issueTicket(secret, 'phone-1', now)
check(validateTicket(secret, ticket, 'phone-1', now, 15 * 60_000) === true, '合法 ticket 通过')
check(validateTicket(secret, ticket, 'phone-2', now, 15 * 60_000) === false, '别的设备用不了这张 ticket')
check(validateTicket(secret, ticket, 'phone-1', now + 16 * 60_000, 15 * 60_000) === false, '过期 ticket 被拒')
check(validateTicket(createTicketSecret(), ticket, 'phone-1', now, 15 * 60_000) === false, '换密钥后 ticket 失效')
check(validateTicket(secret, 'garbage', 'phone-1', now, 15 * 60_000) === false, '垃圾 ticket 被拒')
check(validateTicket(secret, ticket.slice(0, -2) + 'xx', 'phone-1', now, 15 * 60_000) === false, '篡改 ticket 被拒')

console.log(failures === 0 ? 'PASS' : 'FAIL ' + String(failures))
if (failures !== 0) process.exitCode = 1
