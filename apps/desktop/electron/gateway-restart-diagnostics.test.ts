import { expect, test } from 'vitest'

import { formatGatewayRestartResult } from './gateway-restart-diagnostics'
import { runGatewayOwnerRestart } from './local-gateway'

const format = (stdout = '', stderr = '', code = 1) => formatGatewayRestartResult('work', { code, stdout, stderr })

test('restart log preserves a refusal before an unrelated setup hint', async () => {
  const calls: string[][] = []

  const result = await runGatewayOwnerRestart(async args => {
    calls.push(args)

    return { code: 1, stdout: 'Restart refused: gateway is managed by another supervisor\nHint: run hermes setup for optional integrations', stderr: '' }
  }, 'work')

  const log = formatGatewayRestartResult('work', result)

  expect(calls).toEqual([['--profile', 'work', 'gateway', 'restart', '--detach']])
  expect(log).toContain('exited 1: Restart refused: gateway is managed by another supervisor')
  expect(log).not.toContain('hermes setup')
})

test('stderr-only failure survives a trailing hint', () => {
  expect(format('', 'Error: permission denied\nHint: run hermes setup')).toContain('exited 1: Error: permission denied')
})

test('empty output still reports exit status without a dangling colon', () => {
  expect(format('', '', 7)).toBe('[gateway] hermes --profile work gateway restart exited 7')
})

test('long noisy output is bounded and retains the failure, not the full streams', () => {
  const log = format(`${'progress\n'.repeat(4000)}Restart failed: ${'x'.repeat(4000)}\nHint: optional setup`)

  expect(log).toContain('exited 1: Restart failed:')
  expect(log.length).toBeLessThanOrEqual(700)
  expect(log).not.toContain('progress')
  expect(log).toContain('…')
})

test('redacts existing token formats and credential URLs before truncation', () => {
  const log = format('Restart refused: HERMES_DASHBOARD_SESSION_TOKEN=synthetic-session Authorization: Bearer synthetic-bearer https://alice:synthetic-password@example.test/path?token=synthetic-token&ticket=synthetic-ticket api_key=synthetic-key password=synthetic-pass')

  expect(log).toContain('Restart refused')
  expect(log).toContain('<redacted>')

  for (const secret of ['synthetic-session', 'synthetic-bearer', 'alice', 'synthetic-password', 'synthetic-token', 'synthetic-ticket', 'synthetic-key', 'synthetic-pass']) {
    expect(log).not.toContain(secret)
  }
})

test('uses meaningful stderr ahead of stdout hints and strips terminal control sequences', () => {
  const log = format('Hint: setup optional integrations', '\u001b[31mError: restart denied\u001b[0m\nHint: retry later')

  expect(log).toContain('exited 1: Error: restart denied')
  expect(log).not.toContain('\u001b')
  expect(log).not.toContain('Hint:')
})

test('unknown failure text falls back to one bounded line rather than dumping output', () => {
  expect(format('unclassified diagnostic\nHint: setup')).toContain('exited 1: unclassified diagnostic')
})

test('successful restart retains its status and a bounded summary', () => {
  expect(format('Restart requested', '', 0)).toBe('[gateway] hermes --profile work gateway restart exited 0: Restart requested')
})
