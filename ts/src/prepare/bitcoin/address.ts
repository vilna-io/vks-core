import { base58Payload } from '../../internal/base58.js'

const MAIN = 'bip122:000000000019d6689c085ae165831e93'
const TESTS = new Set([
  'bip122:000000000933ea01ad0ee984209779ba',
  'bip122:00000000da84f2bafbbc53dee25a72ae',
  'bip122:00000008819873e925422c1ff0f99f7c',
])
/** Decode only public address scripts, never signed transaction serialization. */
export async function bitcoinAddressScript(address: string, chainGid: string) {
  const test = TESTS.has(chainGid)
  if (chainGid !== MAIN && !test) throw new Error('Unknown Bitcoin network')
  if (!address.toLowerCase().startsWith('bc1') && !address.toLowerCase().startsWith('tb1')) {
    const p2sh = test ? address.startsWith('2') : address.startsWith('3')
    const payload = await base58Payload(address, p2sh ? (test ? 196 : 5) : test ? 111 : 0)
    return p2sh ? `a914${payload.slice(2)}87` : `76a914${payload.slice(2)}88ac`
  }
  if (address !== address.toLowerCase() && address !== address.toUpperCase())
    throw new Error('Invalid Bitcoin mixed case')
  address = address.toLowerCase()
  const head = test ? 'tb' : 'bc'
  if (!address.startsWith(`${head}1`)) throw new Error('Bitcoin recipient network mismatch')
  const alphabet = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
  const data = Array.from(address.slice(3), (c) => alphabet.indexOf(c))
  if (data.length < 7 || data.some((v) => v < 0) || address.length > 90)
    throw new Error('Invalid Bitcoin witness address')
  const expanded = [
    ...Array.from(head, (c) => c.charCodeAt(0) >> 5),
    0,
    ...Array.from(head, (c) => c.charCodeAt(0) & 31),
    ...data,
  ]
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
  let checksum = 1
  for (const v of expanded) {
    const top = checksum >>> 25
    checksum = ((checksum & 0x1ffffff) << 5) ^ v
    for (let i = 0; i < generators.length; i++) if ((top >>> i) & 1) checksum ^= generators[i]!
  }
  const version = data[0]! // The seven-byte minimum above includes this byte.
  if (version > 16 || checksum >>> 0 !== (version === 0 ? 1 : 0x2bc830a3))
    throw new Error('Invalid Bitcoin address checksum')
  let buffer = 0,
    bits = 0
  const program: number[] = []
  for (const v of data.slice(1, -6)) {
    buffer = (buffer << 5) | v
    bits += 5
    while (bits >= 8) {
      bits -= 8
      program.push((buffer >>> bits) & 255)
    }
  }
  if (
    bits >= 5 ||
    ((buffer << (8 - bits)) & 255) !== 0 ||
    program.length < 2 ||
    program.length > 40 ||
    (version === 0 && program.length !== 20 && program.length !== 32) ||
    (version !== 0 && (version !== 1 || program.length !== 32))
  )
    throw new Error('Invalid Bitcoin witness program')
  return `${(version === 0 ? 0 : version + 80).toString(16).padStart(2, '0')}${program.length.toString(16).padStart(2, '0')}${program.map((v) => v.toString(16).padStart(2, '0')).join('')}`
}
