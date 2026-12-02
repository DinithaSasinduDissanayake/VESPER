import { sampleQueue } from '@/queue/sampleQueue'
import type { QueueItem } from '@/queue/types'

export type PlannerCandidate = {
  cve_id: string
  risk_score: number
  model_rank: number
  patch_hours: number | null
  patch_hours_method: string | null
  patch_severity_tier: string | null
  business_criticality: number
  fusion_score: number | null
  score_a: number | null
  score_b: number | null
  score_c: number | null
  cvss_base_score: number | null
  epss_score: number | null
  status_a: string | null
  status_b: string | null
  status_c: string | null
  reason_a: string | null
  reason_b: string | null
  reason_c: string | null
  signals_used: number | null
  signal_coverage: number | null
  snapshot_date_a: string | null
  snapshot_date_b: string | null
  snapshot_date_c: string | null
  baseline_snapshot_date: string | null
  epss_date: string | null
  data_as_of: string | null
  ranking_model: string | null
  model_selection_status: string | null
  // Added from the local NVD parquet when it exists; older backends omit them.
  summary?: string | null
  affected?: [vendor: string, product: string][]
}

export type PlannerRanking = {
  ranking_file: string
  ranking_model: string | null
  model_selection_status: string | null
  synthetic: boolean
  count: number
  vulnerabilities: PlannerCandidate[]
}

export type VulnerabilityFacts = {
  cve_id: string
  description: string
  published_at: string
  last_modified_at: string
  cvss_base_score: number | null
  cvss_version: string | null
  cvss_vector: string | null
  cwe_ids: string[]
  affected: [vendor: string, product: string][]
  nvd_status: string
  snapshot_date: string
}

export type PlannerPeriod = 'day' | 'week' | 'month'

export type PlannerOverride = {
  cve_id: string
  patch_hours?: number | null
  business_criticality?: number
}

export type PlannerRequest = {
  patchers: number
  hours_per_patcher: number
  planning_period: PlannerPeriod
  start_date: string
  overrides: PlannerOverride[]
}

export type PlannedCandidate = PlannerCandidate & {
  priority_value: number
  selected: boolean
  reason: string
  planned_date: string | null
}

export type PlannerResponse = {
  ranking_file: string
  ranking_model: string | null
  model_selection_status: string | null
  synthetic: boolean
  total_cves: number
  patchers: number
  hours_per_patcher: number
  planning_period: PlannerPeriod
  start_date: string
  workdays: number
  daily_capacity_hours: number
  capacity_hours: number
  used_hours: number
  total_priority_value: number
  scheduled: PlannedCandidate[]
  deferred: PlannedCandidate[]
  daily_summaries: {
    date: string
    selected_count: number
    used_hours: number
    capacity_hours: number
  }[]
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, init)
  const body: unknown = await response.json().catch(() => null)
  if (!response.ok) {
    const detail =
      typeof body === 'object' && body !== null && 'detail' in body
        ? body.detail
        : null
    const message =
      typeof detail === 'string'
        ? detail
        : detail == null
          ? `Request failed (${response.status})`
          : JSON.stringify(detail)
    throw new Error(message)
  }
  return body as T
}

// The one place where pages get queue data.
// Today it returns the sample data. Later it becomes a backend call, e.g.
//   const response = await fetch('/api/queue')
//   return (await response.json()) as QueueItem[]
// The response must match the contract types in queue/types.ts.
export async function getQueue(): Promise<QueueItem[]> {
  return sampleQueue
}

// Component D ranking and patch-plan endpoints live here with the queue data
// access functions, so pages do not make direct network requests.
let cachedRanking: PlannerRanking | null = null
let inFlightRanking: Promise<PlannerRanking> | null = null

// Component D ranking and patch-plan endpoints live here with the queue data
// access functions, so pages do not make direct network requests.
export function getPlannerRanking(
  signal?: AbortSignal,
  options?: { forceRefresh?: boolean },
): Promise<PlannerRanking> {
  if (options?.forceRefresh) {
    cachedRanking = null
    inFlightRanking = null
  }
  if (cachedRanking) return Promise.resolve(cachedRanking)
  if (!inFlightRanking) {
    const request = requestJson<PlannerRanking>('/api/d-fusion/ranking')
      .then((data) => {
        cachedRanking = data
        return data
      })
      .finally(() => {
        if (inFlightRanking === request) inFlightRanking = null
      })
    inFlightRanking = request
  }
  if (!signal) return inFlightRanking
  return new Promise<PlannerRanking>((resolve, reject) => {
    if (signal.aborted) {
      reject(new DOMException('Aborted', 'AbortError'))
      return
    }
    const onAbort = () => reject(new DOMException('Aborted', 'AbortError'))
    signal.addEventListener('abort', onAbort, { once: true })
    inFlightRanking!.then(
      (data) => {
        signal.removeEventListener('abort', onAbort)
        resolve(data)
      },
      (error) => {
        signal.removeEventListener('abort', onAbort)
        reject(error)
      },
    )
  })
}

export function getCveDetails(cveId: string, signal?: AbortSignal): Promise<VulnerabilityFacts> {
  return requestJson<VulnerabilityFacts>(`/api/d-fusion/cves/${encodeURIComponent(cveId)}`, { signal })
}

export type ComponentCResponse = {
  cve_id: string
  structural_score: number | null
  score_kind: 'ranking_score'
  score_status: 'available' | 'abstained' | 'not_eligible' | 'already_exploited'
  score_reason: string | null
  raw_pagerank: number | null
  degree: number | null
  pagerank_comparison_percentile: number | null
  cvss_percentile: number | null
  pagerank_cvss_disagreement: number | null
  comparison_status: string
  comparison_reason: string | null
  scoring_population: number
  comparison_population: number | null
  vendor_product_relationships: { vendor: string; product: string }[]
  cwe_ids: string[]
  cpe_evidence_status: 'supported' | 'unavailable' | 'not_evaluated'
  cpe_evidence_reason: string | null
  cwe_evidence_status: 'supported' | 'unavailable' | 'not_evaluated'
  cwe_evidence_reason: string | null
  snapshot_date: string
  reference_time: string
  model_version: string
  provenance: {
    snapshot_id: string
    graph_scope_id: string
    feature_schema_version: string
    provider_model_version: string
    source_record_published_at: string
    source_record_last_modified_at: string
    source_nvd_file: string
    feature_provenance: string
    provider_sha256: string
    scores_sha256: string
    analysis_sha256: string | null
  }
}

export function getComponentCDetails(cveId: string, signal?: AbortSignal): Promise<ComponentCResponse> {
  return requestJson<ComponentCResponse>(`/api/c-graph/cves/${encodeURIComponent(cveId)}`, { signal })
}

export async function downloadPlannerRanking(signal?: AbortSignal): Promise<Blob> {
  const response = await fetch('/api/d-fusion/ranking.csv', { signal })
  if (!response.ok) throw new Error(`Could not download ranking (${response.status})`)
  return response.blob()
}

export function createPlannerPlan(
  request: PlannerRequest,
  signal?: AbortSignal,
): Promise<PlannerResponse> {
  return requestJson<PlannerResponse>('/api/d-fusion/knapsack', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(request),
    signal,
  })
}
