// Component B (exploit timing) live API. Backend: src/vesper/api/b_survival.py.

export type Point = [day: number, chance: number]

export type Features = {
  cvss_base_score: number | null
  attack_vector: string
  attack_complexity: string
  privileges_required: string
  user_interaction: string
  public_exploit_at_publication: boolean
  cwe_ids: string[]
}

export type Driver = {
  feature: string
  label: string
  value: number
  coef: number
  hazard_ratio: number // exp(coef): × risk for this feature
  effect: number // coef × (value − average): + raises risk, − lowers it
}

export type Level = 'High' | 'Medium' | 'Low'
export type Horizon = '30' | '90' | '365'
// null: the window runs past the longest training follow-up (no extrapolation)
export type Risks = Record<Horizon, number | null>

export type Estimate = {
  curve: Point[] // day-0 model: chance of a KEV listing by each day since publication
  by_day: Risks // chance of a listing in the next 30/90/365 days, given none so far
  by_day_from_age: number
  relative_risk: number
  percentile: number | null // the CSV score: day-0 30-day percentile among available CVEs
  band: Level | null // level from the day-0 percentile
  drivers: Driver[]
}

export type Landmark = {
  landmark_used: 'L7' | 'none'
  lm_status: CheckStatus
  lm_reason: string | null
  lm_risk: Risks
  lm_model_version: string | null
  poc_repos_by_L7: number | null
  days_since_first_poc_at_L7: number | null
}

export type Curves = {
  age_days: number
  day0: Point[] // S(t): chance of not being listed by day t, from day 0
  L7: Point[] | null // S(t) given not listed by day 7, from day 7; null when L7 is not used
}

export type CheckStatus = 'available' | 'abstained' | 'already_exploited' | 'not_eligible'
export type LevelSource = 'day0' | 'L7'

export type CveCheck = {
  cve_id: string | null
  status: CheckStatus
  reason: string | null
  published?: string
  age_days?: number
  features: Features | null
  known_kev: boolean
  kev_date: string | null
  score: number | null
  estimate: Estimate | null
  landmark: Landmark | null
  reasons: string[]
  curves: Curves | null
  // The level shown: from L7 when it is used, else day-0
  level?: Level | null
  level_source?: LevelSource | null
  level_percentile?: number | null
  rank?: number | null
  rank_of?: number | null
  lm_percentile_30?: number | null
  first_poc_date?: string | null
  first_exploitdb_date?: string | null // first Exploit-DB entry before the decision time
  population: { label: string; curve: Point[] }
  trained_through: string
  note: string
}

export type PlanRow = {
  rank: number
  cve_id: string
  status: CveCheck['status']
  reason: string | null
  p_before_deadline: number | null
  band: Level | null
  main_driver: string | null
  patch_first: boolean
}

export type ModelInfo = {
  trained_through: string
  train_rows: number
  train_events: number
  levels: Record<string, string[]>
  top_cwes: string[]
  load_seconds?: number | null
  landmark: { model_version: string; train_rows: number; train_events: number } | null
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(url, init)
  } catch {
    throw new Error('No response from the VESPER API. Is the backend running?')
  }
  const body = await response.json().catch(() => null)
  if (!response.ok) {
    const detail = typeof body?.detail === 'string' ? body.detail : `Request failed (HTTP ${response.status})`
    throw new Error(response.status === 503 ? `Timing model not available: ${detail}` : detail)
  }
  return body as T
}

const post = (body: unknown): RequestInit => ({
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
})

export const getModelInfo = () => requestJson<ModelInfo>('/api/b/model')
export const checkCve = (id: string) => requestJson<CveCheck>(`/api/b/cve/${encodeURIComponent(id.trim())}`)
export const predictWhatIf = (features: Features) => requestJson<CveCheck>('/api/b/predict', post(features))
export const planDeadline = (cveIds: string[], deadlineDays: number) =>
  requestJson<{ deadline_days: number; rows: PlanRow[]; note: string }>(
    '/api/b/plan',
    post({ cve_ids: cveIds, deadline_days: deadlineDays }),
  )
