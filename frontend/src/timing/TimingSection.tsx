// Owner: S.S.H. Thennakoon — the Exploit timing card on the CVE detail view.
// From the demo JSON when the CVE is in it, else from the live B API
// (GET /api/b/cve/{id}). If both are missing the card is left out: the Exploit
// timing (B) card above still shows D's copy of the B score.
import type { ReactNode } from 'react'
import type { CveCheck } from '@/api/bSurvival'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import type { QueueItem } from '@/queue/types'
import { SurvivalChart } from './charts'
import { REGENERATE_COMMAND, useTimingData } from './data'
import {
  day,
  isKnownKev,
  reasonsOfDetail,
  shownLevel,
  shownLevelOfCheck,
  timelineOfCheck,
  timelineOfDetail,
} from './format'
import { KnownKev, LevelLine, Reasons, RetrospectiveLabel, Timeline } from './TimingDetail'
import type { TimingDetail } from './types'
import { useBCheck } from './useBCheck'

export function MissingDataCard({ message }: { message: string }) {
  return (
    <Card className="border-destructive/50">
      <CardHeader>
        <CardTitle>Exploit timing data is missing</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        <p className="text-muted-foreground">{message}</p>
        <p>
          Run: <code className="rounded bg-muted px-1 py-0.5 font-mono text-sm">{REGENERATE_COMMAND}</code>
        </p>
      </CardContent>
    </Card>
  )
}

function TimingCard({ label, children }: { label?: string; children: ReactNode }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          Exploit timing <RetrospectiveLabel text={label} />
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">{children}</CardContent>
    </Card>
  )
}

function FromJson({ detail, backtest }: { detail: TimingDetail; backtest: boolean }) {
  const curves = detail.forecast?.curves
  return (
    <TimingCard label={backtest ? `back-test (scored ${day(detail.decision_time)})` : undefined}>
      {isKnownKev(detail) ? (
        <KnownKev date={detail.kev?.date} />
      ) : (
        <>
          <LevelLine shown={shownLevel(detail)} status={detail.status} />
          <Reasons {...reasonsOfDetail(detail)} />
        </>
      )}
      {curves && !isKnownKev(detail) && <SurvivalChart curves={curves} />}
      <Timeline dates={timelineOfDetail(detail)} />
      <p className="text-sm text-muted-foreground">As of {day(detail.decision_time)}.</p>
    </TimingCard>
  )
}

function FromApi({ check }: { check: CveCheck }) {
  return (
    <TimingCard label="Live model output">
      {check.known_kev ? (
        <KnownKev date={check.kev_date} />
      ) : check.status === 'available' ? (
        <>
          <LevelLine shown={shownLevelOfCheck(check)} status={check.status} />
          <Reasons reasons={check.reasons} note={check.landmark?.lm_reason} />
        </>
      ) : (
        <p className="text-muted-foreground">
          No forecast ({check.status.replaceAll('_', ' ')}){check.reason ? `: ${check.reason}` : '.'}
        </p>
      )}
      {check.curves && !check.known_kev && <SurvivalChart curves={check.curves} />}
      <Timeline dates={timelineOfCheck(check)} />
      <p className="text-sm text-muted-foreground">As of {day(check.trained_through)}.</p>
    </TimingCard>
  )
}

export function TimingSection({ item }: { item: QueueItem }) {
  const state = useTimingData()
  const id = item.vulnerability.cve_id
  const cves = state.status === 'ready' ? state.data.cves : undefined
  const current = cves?.current[id]
  const detail = current ?? cves?.backtest[id]
  const check = useBCheck(id, state.status !== 'loading' && !detail)

  if (detail) return <FromJson detail={detail} backtest={!current} />
  if (check.status === 'ready') return <FromApi check={check.data} />
  if (state.status === 'error' && check.status === 'error') return <MissingDataCard message={state.message} />
  return null
}
