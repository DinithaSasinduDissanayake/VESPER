// The 0–100 Composite priority with its urgency badge and a slim bar.
import { UrgencyBadge } from '@/components/UrgencyBadge'
import { Progress } from '@/components/ui/progress'
import { displayScore, urgencyOf, type Urgency } from '@/lib/scoring'
import { cn } from '@/lib/utils'

const barStyles: Record<Urgency, string> = {
  Critical: '*:data-[slot=progress-indicator]:bg-red-700',
  High: '*:data-[slot=progress-indicator]:bg-orange-500',
  Medium: '*:data-[slot=progress-indicator]:bg-amber-400',
  Low: '*:data-[slot=progress-indicator]:bg-muted-foreground',
}

export function PriorityBar({ score, className }: { score: number; className?: string }) {
  return (
    <Progress
      value={score * 100}
      aria-label={`Composite priority ${displayScore(score)} out of 100`}
      className={cn('h-1', barStyles[urgencyOf(score)], className)}
    />
  )
}

export function PriorityScore({ score, className }: { score: number; className?: string }) {
  return (
    <div className={cn('flex w-32 flex-col gap-1.5', className)}>
      <div className="flex items-center justify-between gap-2">
        <span className="text-lg font-semibold tabular-nums">{displayScore(score)}</span>
        <UrgencyBadge score={score} />
      </div>
      <PriorityBar score={score} />
    </div>
  )
}
