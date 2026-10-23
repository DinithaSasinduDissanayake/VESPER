import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

// CVE detail "Why this score" card: same SSR approach as analyse/analyse.test.mjs.
const server = await createServer({ server: { middlewareMode: true }, appType: 'custom' })
after(() => server.close())
const { TextExplanation, TextExplanationView } = await server.ssrLoadModule('/src/queue/TextExplanation.tsx')
const { ModelUnavailableError, ApiUnreachableError } = await server.ssrLoadModule('/src/api/aText.ts')
const render = (Component, props) => renderToStaticMarkup(createElement(Component, props))

const description = 'Remote code execution in the VPN gateway.'
const scored = {
  status: 'available', reason: 'security_cue', score_kind: 'ranking_score', ranking_score: 0.84,
  log_odds: -3.4, uncalibrated_probability: 0.03, model_version: 'a_text-test', trained_through: '2026-10-01',
  horizon_days: 90, model_text: description,
  top_words: { up: [{ term: 'remote code', contribution: 0.3, spans: [[0, 11]] }], down: [] },
  totals: { words: 0.2, char_ngrams: 3.8, intercept: -5.85, offset: -1.55 },
}

test('card is labelled and starts loading', () => {
  const html = render(TextExplanation, { description })
  assert.ok(html.includes('Text signal (A) — live explanation'))
  assert.ok(html.includes('may differ'))
  assert.ok(html.includes('Scoring the description'))
})

test('scored result reuses the Analyse score and highlights', () => {
  const html = render(TextExplanationView, { state: { kind: 'done', result: scored }, description })
  assert.ok(html.includes('0.84'))
  assert.match(html, /<mark[^>]*>Remote code<\/mark>/)
})

test('503 and unreachable show local alerts', () => {
  const a = render(TextExplanationView, { state: { kind: 'error', error: new ModelUnavailableError('model file not found') }, description })
  assert.ok(a.includes('not available') && a.includes('model file not found'))
  const b = render(TextExplanationView, { state: { kind: 'error', error: new ApiUnreachableError('x') }, description })
  assert.ok(b.includes('Cannot reach the VESPER API'))
})
