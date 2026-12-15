// Owner: S.S.H. Thennakoon — the Exploit timing (B) card of the CVE detail view:
// a level, not a number. From the demo JSON's forecast when the CVE is in it
// (L7 when used, else day-0), else from D's copy of B's day-0 percentile.
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { useTimingData } from './data'
import { isKnownKev, levelOfPercentile, shownLevel } from './format'
import { KnownKev, LevelLine } from './TimingDetail'

type Props = {
  cveId: string
  score: number | null // D's score_b: the CSV score (day-0 30-day percentile)
  status?: string | null
  reason?: string | null
}

export function TimingSignalCard({ cveId, score, status, reason }: Props) {
  const state = useTimingData()
  const detail = state.status === 'ready' ? state.data.cves.current[cveId] : undefined
  const knownKev = detail ? isKnownKev(detail) : status === 'already_exploited'

  let body
  if (knownKev) body = <KnownKev date={detail?.kev?.date} />
  else if (detail) body = <LevelLine shown={shownLevel(detail)} status={detail.status} />
  else {
    const level = levelOfPercentile(status === 'available' || !status ? score : null)
    body = <LevelLine shown={{ level, rank: null, rankOf: null, source: level ? 'day0' : null }} />
  }
  return (
    <Card>
      <CardHeader>
        <CardDescription>Exploit timing (B)</CardDescription>
        <CardTitle className="text-lg font-semibold">{body}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-1 text-muted-foreground">
        {status && status !== 'available' && !knownKev && (
          <p>
            Status: <span className="font-medium text-foreground">{status.replaceAll('_', ' ')}</span>
          </p>
        )}
        {reason && !knownKev && status !== 'available' && <p>{reason}</p>}
        <p>A rank of how soon it may be attacked (added to CISA KEV), not a probability.</p>
      </CardContent>
    </Card>
  )
}
