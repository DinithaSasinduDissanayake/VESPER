// The ranking's own 0–100 value for one signal, or why there is none.
import { formatScore, signalValue } from '@/lib/scoring'

export function SignalSummary({ score, status, reason, note }: {
  score: number | null
  status: string | null
  reason: string | null
  note: string
}) {
  const value = signalValue(score, status)
  return (
    <div className="flex flex-col gap-1">
      <p>
        <span className="text-3xl font-semibold tabular-nums">{formatScore(value)}</span>
        {value !== null && <span className="text-muted-foreground"> / 100</span>}
      </p>
      <p className="text-sm text-muted-foreground">
        {value !== null
          ? note
          : `No ranking value${status && status !== 'available' ? `: ${status.replaceAll('_', ' ')}` : ''}.`}
        {value === null && reason ? ` ${reason}` : ''}
      </p>
    </div>
  )
}
