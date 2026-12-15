// Small formatting helpers for the Exploit timing views.
import type { Band, Level, TimingDetail } from './types'

export function day(iso: string): string {
  return iso.slice(0, 10)
}

export function percentText(value: number, digits = 2): string {
  return `${(value * 100).toFixed(digits)}%`
}

// Y-axis range around the values, so small changes near 1 are visible.
export function zoomedDomain(values: number[]): [number, number] {
  const min = Math.min(...values)
  const max = Math.max(...values)
  const spread = max - min || 1e-6
  return [Math.max(0, min - spread * 0.1), Math.min(1, max + spread * 0.1)]
}

// Percent tick labels with only as many decimals as the axis range needs to tell
// the 5 ticks apart.
export function axisPercent([min, max]: [number, number]): (value: number) => string {
  const step = ((max - min) * 100) / 4
  const digits = step >= 1 ? 0 : Math.min(3, Math.ceil(-Math.log10(step)))
  return (value) => `${(value * 100).toFixed(digits)}%`
}

export function bandLabel(band: Band): string {
  return band.end_day === null ? `${band.start_day}+ days` : `${band.start_day}–${band.end_day} days`
}

// "Apache Karaf (Apache Software Foundation)", or the start of the description.
export function whatItIs(detail: { product: string | null; vendor: string | null; description: string | null }): string {
  if (detail.product) return detail.vendor ? `${detail.product} (${detail.vendor})` : detail.product
  return detail.description ?? '—'
}

// High / Medium / Low from a percentile, as frontend_export.level_of: High = top 5%,
// Medium = next 15%, Low = the rest.
export function levelOfPercentile(percentile: number | null | undefined): Level | null {
  if (percentile === null || percentile === undefined) return null
  if (percentile >= 0.95) return 'High'
  if (percentile >= 0.8) return 'Medium'
  return 'Low'
}

// The level shown for a CVE: the forecast's (L7 when it is used, else day-0) when the
// JSON has one, else the day-0 level of the detail (back-test CVEs).
export type ShownLevel = {
  level: Level | null
  rank: number | null
  rankOf: number | null
  source: 'day0' | 'L7' | null
}

export function shownLevel(detail: TimingDetail): ShownLevel {
  const forecast = detail.forecast
  if (forecast) {
    return { level: forecast.level, rank: forecast.rank, rankOf: forecast.rank_of, source: forecast.level_source }
  }
  return { level: detail.level, rank: detail.rank, rankOf: detail.rank_of, source: detail.level ? 'day0' : null }
}

export function isKnownKev(detail: TimingDetail): boolean {
  return detail.forecast?.known_kev ?? detail.status === 'already_exploited'
}

// The steps of the exploit timeline; a missing step is null and not shown.
export type TimelineDates = {
  published: string | null
  firstPoc: string | null
  exploitDb: string | null
  kev: string | null
}

export function timelineOfDetail(detail: TimingDetail): TimelineDates {
  const exploit = detail.evidence.find((item) => item.kind === 'exploit')
  return {
    published: day(detail.published),
    firstPoc: detail.forecast?.first_poc_date ?? null,
    exploitDb: exploit ? day(exploit.date) : null,
    kev: detail.kev ? day(detail.kev.date) : null,
  }
}

export function timelineOfCheck(check: {
  published?: string
  first_poc_date?: string | null
  first_exploitdb_date?: string | null
  kev_date: string | null
}): TimelineDates {
  return {
    published: check.published ? day(check.published) : null,
    firstPoc: check.first_poc_date ?? null,
    exploitDb: check.first_exploitdb_date ?? null,
    kev: check.kev_date ? day(check.kev_date) : null,
  }
}

// The reasons shown: the forecast's (export reason_1..3) when the JSON has one,
// else the back-test CVE's own list; the L7 reason is a small note.
export function reasonsOfDetail(detail: TimingDetail): { reasons: string[]; note: string | null } {
  const forecast = detail.forecast
  return { reasons: forecast ? forecast.reasons : detail.reasons, note: forecast?.landmark?.lm_reason ?? null }
}

// The level shown from a live API answer (L7 when it is used, else day-0).
export function shownLevelOfCheck(check: {
  level?: Level | null
  rank?: number | null
  rank_of?: number | null
  level_source?: 'day0' | 'L7' | null
}): ShownLevel {
  return { level: check.level ?? null, rank: check.rank ?? null, rankOf: check.rank_of ?? null, source: check.level_source ?? null }
}
