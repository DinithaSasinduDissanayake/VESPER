// The five input signals of one ranked CVE as compact chips.
import type { PlannerCandidate } from '@/api/queue'
import { Badge } from '@/components/ui/badge'
import { formatCvss, formatEpss, formatScore, signalValue } from '@/lib/scoring'
import { cn } from '@/lib/utils'

function Chip({ label, value, title }: { label: string; value: string; title: string }) {
  return (
    <Badge variant="outline" title={title} className={cn('h-6 gap-1.5', value === '—' && 'border-dashed')}>
      <span className="text-muted-foreground">{label}</span>
      <span className="font-semibold tabular-nums">{value}</span>
    </Badge>
  )
}

// Why a signal has no number, in words, for the chip tooltip.
function signalTitle(about: string, status: string | null, reason: string | null) {
  const state = status && status !== 'available' ? status.replaceAll('_', ' ') : null
  return [about, state, reason].filter(Boolean).join(' · ')
}

export function SignalChips({ candidate }: { candidate: PlannerCandidate }) {
  return (
    <div className="flex flex-wrap gap-1.5">
      <Chip label="CVSS" value={formatCvss(candidate.cvss_base_score)} title="Technical severity, 0–10" />
      <Chip label="EPSS" value={formatEpss(candidate.epss_score)} title="EPSS estimate of exploitation activity in 30 days" />
      <Chip label="Text" value={formatScore(signalValue(candidate.score_a, candidate.status_a))} title={signalTitle('Text signal, 0–100', candidate.status_a, candidate.reason_a)} />
      <Chip label="Timing" value={formatScore(signalValue(candidate.score_b, candidate.status_b))} title={signalTitle('Exploit timing, 0–100', candidate.status_b, candidate.reason_b)} />
      <Chip label="Structural" value={formatScore(signalValue(candidate.score_c, candidate.status_c))} title={signalTitle('Structural relationships, 0–100', candidate.status_c, candidate.reason_c)} />
    </div>
  )
}
