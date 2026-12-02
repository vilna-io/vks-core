export async function base58Payload(address: string, prefix: number): Promise<string> {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
  let value = 0n
  for (const c of address) {
    const digit = alphabet.indexOf(c)
    if (digit < 0) throw new Error('Invalid address encoding')
    value = value * 58n + BigInt(digit)
  }
  let hex = value.toString(16)
  if (hex.length % 2) hex = `0${hex}`
  hex = '00'.repeat(/^1*/.exec(address)?.[0].length ?? 0) + hex
  if (hex.length !== 50 || parseInt(hex.slice(0, 2), 16) !== prefix)
    throw new Error('Invalid address network')
  const payload = Uint8Array.from(hex.slice(0, 42).match(/../g) ?? [], (v) => parseInt(v, 16))
  const first = await crypto.subtle.digest('SHA-256', payload)
  const second = await crypto.subtle.digest('SHA-256', first)
  const checksum = Array.from(new Uint8Array(second).slice(0, 4), (v) =>
    v.toString(16).padStart(2, '0'),
  ).join('')
  if (hex.slice(42) !== checksum) throw new Error('Invalid address checksum')
  return hex.slice(0, 42)
}

/** Tron Base58Check address to lowercase 21-byte protocol hex, including 0x41.
 * Rejects other networks and invalid checksums; performs no external reads. */
export async function tronAddressPayload(address: string): Promise<string> {
  return base58Payload(address, 0x41)
}
