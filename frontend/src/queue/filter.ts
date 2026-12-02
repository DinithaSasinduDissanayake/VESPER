// Search and urgency filtering for the priority queue.
import type { PlannerCandidate } from '@/api/queue'
import { urgencyOf, type Urgency } from '@/lib/scoring'

export type UrgencyFilter = 'All' | Urgency

// Everything a search can match: CVE ID, vendor, product and summary.
export function searchText(row: PlannerCandidate): string {
  return [row.cve_id, ...(row.affected ?? []).flat(), row.summary ?? ''].join(' ').toLowerCase()
}

export function filterRanking(
  rows: { row: PlannerCandidate; text: string }[],
  search: string,
  urgency: UrgencyFilter,
): PlannerCandidate[] {
  const term = search.trim().toLowerCase()
  return rows
    .filter(({ row, text }) => (urgency === 'All' || urgencyOf(row.risk_score) === urgency) && text.includes(term))
    .map(({ row }) => row)
}
