const validDecimals = (decimals: number) =>
  Number.isInteger(decimals) && decimals >= 0 && decimals <= 64

/** Conversion for payloads, independent from display rounding. */
export function toBaseUnits(value: string, decimals: number): string | null {
  if (!validDecimals(decimals)) return null
  const normalized = value.trim().replace(',', '.')
  if (!/^\d+(?:\.\d+)?$/.test(normalized)) return null
  const [whole, fraction = ''] = normalized.split('.')
  if (fraction.length > decimals) return null
  const units = (whole + fraction.padEnd(decimals, '0')).replace(/^0+/, '')
  return units || null
}

export function fromBaseUnits(value: string, decimals: number): string | null {
  if (!validDecimals(decimals) || !/^\d+$/.test(value)) return null
  const digits = value.replace(/^0+(?=\d)/, '').padStart(decimals + 1, '0')
  if (!decimals) return digits
  const fraction = digits.slice(-decimals).replace(/0+$/, '')
  return digits.slice(0, -decimals) + (fraction ? `.${fraction}` : '')
}

export type AmountAction = 'transfer' | 'approve' | 'delegate' | 'sponsor'
/** Zero is accepted for authorization/revocation actions, but not transfers. */
export function parseActionAmount(
  value: string,
  decimals: number,
  action: AmountAction,
): string | null {
  const positive = toBaseUnits(value, decimals)
  if (positive !== null || action === 'transfer') return positive
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 64) return null
  const normalized = value.trim().replace(',', '.')
  if (!/^0+(?:\.0+)?$/.test(normalized)) return null
  return (normalized.split('.')[1]?.length ?? 0) <= decimals ? '0' : null
}

/** Exact presentation retains signed units even when metadata is unavailable. */
export function exactAmount(rawAmount: string, decimals?: number): Readonly<{ rawAmount: string; displayAmount?: string }> {
  if (!/^[0-9]+$/.test(rawAmount)) throw new Error('Invalid raw amount')
  if (decimals === undefined) return Object.freeze({ rawAmount })
  const displayAmount = fromBaseUnits(rawAmount, decimals)
  if (displayAmount === null) throw new Error('Invalid decimals')
  return Object.freeze({ rawAmount, displayAmount })
}
