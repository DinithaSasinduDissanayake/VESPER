// The urgency band of a 0–1 score, as a coloured badge.
import { Badge } from '@/components/ui/badge'
import { urgencyOf, type Urgency } from '@/lib/scoring'
import { cn } from '@/lib/utils'

const urgencyStyles: Record<Urgency, string> = {
  Critical: 'border-red-600/30 bg-red-600/15 text-red-800 dark:border-red-500/40 dark:bg-red-500/20 dark:text-red-200',
  High: 'border-orange-600/30 bg-orange-500/15 text-orange-900 dark:border-orange-500/40 dark:bg-orange-500/20 dark:text-orange-200',
  Medium: 'border-amber-600/30 bg-amber-500/15 text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/20 dark:text-amber-200',
  Low: 'border-border bg-muted text-muted-foreground',
}

export function UrgencyBadge({ score, className }: { score: number; className?: string }) {
  const urgency = urgencyOf(score)
  return <Badge className={cn('min-w-16', urgencyStyles[urgency], className)}>{urgency}</Badge>
}
