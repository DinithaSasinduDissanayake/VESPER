// One scoring language for the whole UI: 0–1 scores are shown as 0–100 integers,
// grouped into four urgency bands. These bands are display thresholds only; they do
// not turn a ranking score into a probability.

export type Urgency = 'Critical' | 'High' | 'Medium' | 'Low'

export const URGENCY_LEVELS: Urgency[] = ['Critical', 'High', 'Medium', 'Low']

// Lowest display score of each band.
export const URGENCY_MIN: Record<Urgency, number> = { Critical: 85, High: 70, Medium: 45, Low: 0 }

export function displayScore(score: number): number {
  return Math.round(score * 100)
}

// The band follows the displayed integer, so the number and the badge never disagree.
export function urgencyOf(score: number): Urgency {
  const shown = displayScore(score)
  return URGENCY_LEVELS.find((level) => shown >= URGENCY_MIN[level]) ?? 'Low'
}

export function formatScore(score: number | null | undefined): string {
  return score == null ? '—' : String(displayScore(score))
}

export function formatCvss(cvss: number | null | undefined): string {
  return cvss == null ? '—' : cvss.toFixed(1)
}

export function formatEpss(epss: number | null | undefined): string {
  if (epss == null) return '—'
  // A small real value must not read as zero.
  if (epss > 0 && epss < 0.01) return '<1%'
  return `${Math.round(epss * 100)}%`
}

// A ranking signal counts only when its status does not say it is unavailable.
export function signalValue(score: number | null | undefined, status: string | null | undefined): number | null {
  if (status && status !== 'available') return null
  return score ?? null
}

// Backend messages use internal workstream names; show product terms instead.
export function plainMessage(message: string): string {
  const names: Record<string, string> = {
    A: 'Text signal',
    B: 'Exploit timing',
    C: 'Structural relationships',
    D: 'Composite priority',
  }
  return message.replace(/\bComponent ([ABCD])\b/g, (_, letter: string) => names[letter])
}

type ReasonInput = {
  model_rank: number
  cvss_base_score: number | null
  epss_score: number | null
  score_a: number | null
  score_b: number | null
  score_c: number | null
  status_a: string | null
  status_b: string | null
  status_c: string | null
  signals_used: number | null
}

// Two to four plain-English reasons, strongest first, using only values the ranking has.
export function priorityReasons(row: ReasonInput): string[] {
  const found: { strength: number; text: string }[] = []
  const { cvss_base_score: cvss, epss_score: epss } = row
  const text = signalValue(row.score_a, row.status_a)
  const timing = signalValue(row.score_b, row.status_b)
  const structure = signalValue(row.score_c, row.status_c)

  if (cvss != null && cvss >= 7) {
    found.push({
      strength: cvss / 10,
      text: `${cvss >= 9 ? 'Critical' : 'High'} technical severity: CVSS ${formatCvss(cvss)} out of 10.`,
    })
  }
  if (epss != null && epss >= 0.1) {
    found.push({
      // EPSS is heavily skewed towards zero, so 10% and above already stands out.
      strength: 0.7 + epss * 0.3,
      text: `EPSS estimates a ${formatEpss(epss)} chance of exploitation activity in the next 30 days.`,
    })
  }
  if (timing != null && timing >= 0.7) {
    found.push({
      strength: timing,
      text: `Exploit timing ranks it among the CVEs likely to be exploited sooner (${displayScore(timing)}/100, a relative rank).`,
    })
  }
  if (text != null && text >= 0.7) {
    found.push({
      strength: text,
      text: `Its description reads like CVEs that were later actively exploited (Text signal ${displayScore(text)}/100).`,
    })
  }
  if (structure != null && structure >= 0.7) {
    found.push({
      strength: structure,
      text: `It is prominent in the product and weakness graph (Structural relationships ${displayScore(structure)}/100).`,
    })
  }

  const reasons = found.sort((a, b) => b.strength - a.strength).slice(0, 4).map((reason) => reason.text)
  if (reasons.length < 2) {
    reasons.push(`It is ranked #${row.model_rank.toLocaleString()} in the current priority queue.`)
  }
  if (reasons.length < 2) {
    reasons.push(
      row.signals_used == null
        ? 'No single signal stands out; the position comes from the combined Composite priority.'
        : `No single signal stands out; the position combines ${row.signals_used} of 5 available signals.`,
    )
  }
  return reasons
}

export const PROVISIONAL_TEXT =
  'Composite priority is an equal-weight combination of up to five signals. It is not a trained or validated prediction and not a probability. Signal snapshots have mixed dates, and patch effort is estimated from CVSS severity.'
