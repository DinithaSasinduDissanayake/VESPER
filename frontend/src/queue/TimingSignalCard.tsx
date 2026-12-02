// Exploit timing on the CVE detail view: the live model's 30/90/365-day estimate,
// falling back to the saved model export and the ranking value.
import { useEffect, useState } from 'react'
import { Timer } from 'lucide-react'
import { checkCve, type CveCheck } from '@/api/bSurvival'
import type { PlannerCandidate, VulnerabilityFacts } from '@/api/queue'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { percentText } from '@/timing/format'
import { LevelBadge } from '@/timing/TimingDetail'
import { TimingSection } from '@/timing/TimingSection'
import { SignalSummary } from './SignalSummary'
import type { QueueItem } from './types'

type Live = { state: 'loading' | 'unavailable' } | { state: 'done'; result: CveCheck }

function useLiveTiming(cveId: string): Live {
  const [live, setLive] = useState<Live>({ state: 'loading' })
  useEffect(() => {
    // The detail view is keyed by CVE, so the state starts as loading for each one.
    let active = true
    checkCve(cveId).then(
      (result) => { if (active) setLive({ state: 'done', result }) },
      () => { if (active) setLive({ state: 'unavailable' }) },
    )
    return () => { active = false }
  }, [cveId])
  return live
}

// TimingSection reads a queue row; build one from the planner row and NVD facts.
function timingItem(facts: VulnerabilityFacts | null, candidate: PlannerCandidate): QueueItem {
  return {
    vulnerability: {
      cve_id: candidate.cve_id,
      description: facts?.description ?? '',
      cvss_base_score: facts?.cvss_base_score ?? candidate.cvss_base_score,
      affected: facts?.affected ?? [],
    },
    epss: candidate.epss_score,
    scores: [],
  }
}

function Estimate({ result }: { result: CveCheck }) {
  const estimate = result.estimate
  if (result.status !== 'available' || !estimate) {
    return (
      <p className="text-sm">
        <span className="font-medium">{result.status === 'already_exploited' ? 'Already exploited. ' : 'No live estimate. '}</span>
        {result.reason}
      </p>
    )
  }
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm text-muted-foreground">Live timing urgency</span>
        <LevelBadge level={estimate.band} />
        <span className="text-xs text-muted-foreground">
          Riskier than {Math.round(estimate.percentile * 100)}% of eligible CVEs
        </span>
      </div>
      <dl className="grid grid-cols-3 gap-2">
        {(['30', '90', '365'] as const).map((days) => (
          <div key={days} className="rounded-lg bg-muted/50 p-3">
            <dt className="text-xs text-muted-foreground">Within {days} days</dt>
            <dd className="text-xl font-semibold tabular-nums">{percentText(estimate.by_day[days])}</dd>
          </div>
        ))}
      </dl>
      <p className="text-xs text-muted-foreground">Model estimate of a CISA KEV listing from publication. Because KEV listings are rare overall, even a ~1% estimate ranks near the top.</p>
      {estimate.drivers.length > 0 && (
        <div className="flex flex-col gap-1">
          <p className="text-sm font-medium">Top drivers</p>
          <ul className="flex flex-col gap-1 text-sm">
            {estimate.drivers.slice(0, 3).map((driver) => (
              <li key={driver.feature} className="flex justify-between gap-3">
                <span className="min-w-0">{driver.label}</span>
                <span className="shrink-0 text-muted-foreground">{driver.effect > 0 ? '▲ raises' : '▼ lowers'} urgency</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="text-xs text-muted-foreground">{result.note}</p>
    </div>
  )
}

export function TimingSignalCard({ candidate, facts }: { candidate: PlannerCandidate; facts: VulnerabilityFacts | null }) {
  const live = useLiveTiming(candidate.cve_id)
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><Timer aria-hidden="true" className="size-4 text-stream-timing" /> Exploit timing</CardTitle>
          <CardDescription>How soon this CVE is likely to be exploited. An estimate, not a certainty.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <SignalSummary score={candidate.score_b} status={candidate.status_b} reason={candidate.reason_b} note="Relative value used in the current ranking." />
          {live.state === 'loading' && <p role="status" className="text-sm text-muted-foreground">Loading the live estimate…</p>}
          {live.state === 'unavailable' && <p className="text-sm text-muted-foreground">The live estimate is not available right now.</p>}
          {live.state === 'done' && <Estimate result={live.result} />}
        </CardContent>
      </Card>
      {live.state === 'unavailable' && <TimingSection item={timingItem(facts, candidate)} />}
    </div>
  )
}
