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
