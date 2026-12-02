import type { ActionPresentation, DisplayFact, PresentationResult } from './types.js'
export function record(value: unknown): Record<string, unknown> | undefined { return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined }
export function text(value: unknown): value is string { return typeof value === 'string' && value.length > 0 }
export function fact(label: string, value: string, monospace = false): DisplayFact { return { label: `signing:${label}`, value, monospace } }
export function failure(code: 'invalid-data' | 'unsupported-action' | 'context-mismatch' = 'invalid-data'): PresentationResult { return { ok: false, error: { code } } }
export function success(presentation: ActionPresentation): PresentationResult { return { ok: true, presentation } }
