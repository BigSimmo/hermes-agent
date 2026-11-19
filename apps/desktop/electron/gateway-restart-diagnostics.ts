import { stripVTControlCharacters } from 'node:util'

import { redactSecrets } from './ssh-connection'

// Redact BEFORE bounding: truncating a credential first can hide its identifying suffix.
function safeDiagnostic(text: string, limit: number): string {
  const safe = redactSecrets(stripVTControlCharacters(text))
    // URLs are not needed to explain a restart refusal; omit credentials, paths and queries alike.
    .replace(/\b[a-z][a-z\d+.-]*:\/\/[^\s<>"']+/gi, '<redacted-url>')
    .replace(/((?:[\w-]*(?:token|secret|password|passwd|api[_-]?key|credential)[\w-]*)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi, '$1<redacted>')
    .replace(/\p{Cc}/gu, ' ')
    .trim()

  return safe.length > limit ? `${safe.slice(0, limit - 1)}…` : safe
}

/** Format only: never starts or controls a gateway. Emit one bounded, redacted diagnostic,
 * preferring a failure over trailing setup hints (stdout and stderr are not chronological). */
export function formatGatewayRestartResult(ownerProfile: string, result: { code: number; stdout: string; stderr: string }): string {
  const lines = [result.stderr, result.stdout].flatMap(stream => stripVTControlCharacters(stream)
    .split(/\r?\n/).map(line => line.trim()).filter(Boolean))

  const diagnostic = lines.filter(line => !/^(?:hint|tip|note)\s*:/i.test(line))

  const reason = diagnostic.find(line => /\b(?:error|fail\w*|refus\w*|denied|cannot|can't|unable|timed? out|exception)\b/i.test(line))
    || diagnostic[0] || lines[0] || ''

  const summary = safeDiagnostic(reason, 512)

  return `[gateway] hermes --profile ${safeDiagnostic(ownerProfile, 96)} gateway restart exited ${result.code}${summary ? `: ${summary}` : ''}`
}
