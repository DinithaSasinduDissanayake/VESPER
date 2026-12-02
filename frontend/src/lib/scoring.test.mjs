import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createServer } from 'vite'

const server = await createServer({ server: { middlewareMode: true }, appType: 'custom' })
after(() => server.close())
const { displayScore, urgencyOf, formatCvss, formatEpss, priorityReasons, plainMessage } = await server.ssrLoadModule('/src/lib/scoring.ts')
const { filterRanking, searchText } = await server.ssrLoadModule('/src/queue/filter.ts')

test('scores become 0–100 integers and the band follows the shown number', () => {
  assert.equal(displayScore(0.8449), 84)
  assert.deepEqual([0.85, 0.846, 0.844, 0.7, 0.694, 0.45, 0.444, 0].map(urgencyOf),
    ['Critical', 'Critical', 'High', 'High', 'Medium', 'Medium', 'Low', 'Low'])
})

test('CVSS and EPSS formatting keeps missing, zero and tiny values distinct', () => {
  assert.equal(formatCvss(9.8), '9.8')
  assert.equal(formatCvss(10), '10.0')
  assert.equal(formatEpss(0.94), '94%')
  assert.equal(formatEpss(0.002), '<1%')
  assert.equal(formatEpss(0), '0%')
  assert.equal(formatEpss(null), '—')
})

test('every CVE gets two to four reasons and unavailable signals are not used', () => {
  const row = { model_rank: 7, cvss_base_score: null, epss_score: null, score_a: null, score_b: null, score_c: 0.99, status_a: null, status_b: null, status_c: 'abstained', signals_used: 1 }
  const quiet = priorityReasons(row)
  assert.equal(quiet.length, 2)
  assert.ok(!quiet.join(' ').includes('Structural'))
  const loud = priorityReasons({ ...row, cvss_base_score: 9.8, epss_score: 0.94, score_a: 0.9, score_b: 0.9, status_c: 'available' })
  assert.equal(loud.length, 4)
})

test('internal workstream names are replaced in backend messages', () => {
  assert.equal(plainMessage('Component D ranking file not found.'), 'Composite priority ranking file not found.')
})

test('queue search covers CVE ID, vendor, product and summary, with the urgency filter', () => {
  const rows = [
    { cve_id: 'CVE-2026-0001', risk_score: 0.9, summary: 'Overflow in parser', affected: [['acme', 'widget']] },
    { cve_id: 'CVE-2026-0002', risk_score: 0.2 },
  ].map((row) => ({ row, text: searchText(row) }))
  for (const term of ['0001', 'ACME', 'widget', 'overflow']) assert.equal(filterRanking(rows, term, 'All').length, 1, term)
  assert.deepEqual(filterRanking(rows, '', 'Low').map((row) => row.cve_id), ['CVE-2026-0002'])
})
