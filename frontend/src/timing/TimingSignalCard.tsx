// Owner: S.S.H. Thennakoon — the Exploit timing (B) card of the CVE detail view:
// a level, not a number. From the demo JSON's forecast when the CVE is in it
// (L7 when used, else day-0), else from the live B API (GET /api/b/cve/{id}),
// and only when the API cannot be reached from D's copy of B's day-0 percentile.
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { useTimingData } from './data'
import { isKnownKev, levelOfPercentile, shownLevel, shownLevelOfCheck } from './format'
import { KnownKev, LevelLine } from './TimingDetail'
import { useBCheck } from './useBCheck'

type Props = {
  cveId: string
  score: number | null // D's score_b: the CSV score (day-0 30-day percentile)
  status?: string | null
  reason?: string | null
}

export function TimingSignalCard({ cveId, score, status, reason }: Props) {
  const state = useTimingData()
  const detail = state.status === 'ready' ? state.data.cves.current[cveId] : undefined
  const check = useBCheck(cveId, state.status !== 'loading' && !detail)
  const live = check.status === 'ready' ? check.data : undefined

  let knownKev: boolean
  let shownStatus = status
  let shownReason = reason
  let body
  let source: string
  if (detail) {
    knownKev = isKnownKev(detail)
    body = knownKev ? (
      <KnownKev date={detail.kev?.date} />
    ) : (
      <LevelLine shown={shownLevel(detail)} status={detail.status} />
    )
    source = 'From the exploit timing export.'
  } else if (live) {
    knownKev = live.known_kev
    shownStatus = live.status
    shownReason = live.reason
    body = knownKev ? <KnownKev date={live.kev_date} /> : <LevelLine shown={shownLevelOfCheck(live)} />
    source = 'From the live exploit timing model.'
  } else if (check.status === 'loading' || state.status === 'loading') {
    knownKev = false
    body = <span className="text-base font-normal text-muted-foreground">Loading…</span>
    source = ''
  } else {
    knownKev = status === 'already_exploited'
    const level = levelOfPercentile(status === 'available' || !status ? score : null)
    body = (
      <LevelLine
        shown={{
          level,
          rank: null,
          rankOf: null,
          source: level ? 'day0' : null,
        }}
      />
    )
    source = 'The live model could not be reached: day-0 level from the ranking file.'
  }
  return (
    <Card>
      <CardHeader>
        <CardDescription>Exploit timing (B)</CardDescription>
        <CardTitle className="text-lg font-semibold">{body}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-1 text-muted-foreground">
        {shownStatus && shownStatus !== 'available' && !knownKev && (
          <p>
            Status: <span className="font-medium text-foreground">{shownStatus.replaceAll('_', ' ')}</span>
          </p>
        )}
        {shownReason && !knownKev && shownStatus !== 'available' && <p>{shownReason}</p>}
        <p>A rank of how soon it may be attacked (added to CISA KEV), not a probability.</p>
        {source && <p className="text-xs">{source}</p>}
      </CardContent>
    </Card>
  )
}
