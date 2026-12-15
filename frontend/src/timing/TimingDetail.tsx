// Small building blocks for the plain-language Exploit timing views.
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'
import type { ScoreStatus } from '@/queue/types'
import type { ShownLevel } from './format'
import type { Level, TimingDetail } from './types'

export function RetrospectiveLabel({ text = 'Real model output (retrospective)' }: { text?: string }) {
  return (
    <span className="rounded-md border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-xs font-medium text-amber-800 dark:text-amber-300">
      {text}
    </span>
  )
}

const levelStyles: Record<Level, string> = {
  High: 'bg-red-600 text-white dark:bg-red-500',
  Medium: 'bg-amber-500 text-black',
  Low: 'bg-emerald-600 text-white dark:bg-emerald-500',
}

export function LevelBadge({ level, status }: { level: Level | null | undefined; status?: ScoreStatus }) {
  if (status === 'already_exploited') return <Badge className="bg-red-900 text-white">Already attacked</Badge>
  if (!level) return <Badge variant="outline">No score</Badge>
  return <Badge className={cn('min-w-16 justify-center', levelStyles[level])}>{level}</Badge>
}

// "High · #12 of 4,301 · updated at day 7"
export function LevelLine({ shown, status }: { shown: ShownLevel; status?: ScoreStatus }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <LevelBadge level={shown.level} status={status} />
      {shown.rank !== null && shown.rankOf !== null && (
        <span className="text-sm text-muted-foreground">
          #{shown.rank.toLocaleString()} of {shown.rankOf.toLocaleString()}
          {shown.source === 'L7' ? ' with a day-7 forecast' : ''}
        </span>
      )}
      {shown.source === 'L7' && (
        <span className="rounded-md border px-1.5 py-0.5 text-xs text-muted-foreground">updated at day 7</span>
      )}
    </span>
  )
}

export function KnownKev({ date }: { date: string | null | undefined }) {
  return (
    <span className="inline-flex items-center gap-2">
      <Badge className="bg-red-900 text-white">Already attacked</Badge>
      <span className="font-medium">Already attacked since {date ?? 'an unknown date'}</span>
    </span>
  )
}


// The export's reason_1..3 (from the L7 model when it is used, else day-0), plus
// lm_reason as a small note. Back-test CVEs have no forecast: their old rule-based list.
export function Reasons({ detail }: { detail: TimingDetail }) {
  const forecast = detail.forecast
  const reasons = forecast ? forecast.reasons : detail.reasons
  const note = forecast?.landmark?.lm_reason
  return (
    <div className="flex flex-col gap-1">
      {reasons.length > 0 && (
        <ul className="flex list-disc flex-col gap-1 pl-5">
          {reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
      )}
      {note && <p className="text-xs text-muted-foreground">Updated forecast: {note}</p>}
    </div>
  )
}
