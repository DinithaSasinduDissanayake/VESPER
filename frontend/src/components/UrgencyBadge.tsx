// The urgency band of a 0–1 score, as a coloured badge.
import { Badge } from '@/components/ui/badge'
import { urgencyOf, type Urgency } from '@/lib/scoring'
import { cn } from '@/lib/utils'

const urgencyStyles: Record<Urgency, string> = {
  Critical: 'bg-red-700 text-white',
  High: 'bg-orange-500 text-black',
  Medium: 'bg-amber-300 text-black',
  Low: 'bg-muted text-foreground',
}

export function UrgencyBadge({ score, className }: { score: number; className?: string }) {
  const urgency = urgencyOf(score)
  return <Badge className={cn('min-w-16', urgencyStyles[urgency], className)}>{urgency}</Badge>
}
