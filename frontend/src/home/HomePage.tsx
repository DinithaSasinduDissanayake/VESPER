import { useEffect, useMemo, useState } from 'react'
import { ArrowRight, Database } from 'lucide-react'
import { getPlannerRanking, type PlannerRanking } from '@/api/queue'
import { PriorityScore } from '@/components/PriorityScore'
import { ProvisionalNote } from '@/components/ProvisionalNote'
import { UrgencyBadge } from '@/components/UrgencyBadge'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { Separator } from '@/components/ui/separator'
import { formatCvss, formatEpss, URGENCY_LEVELS, URGENCY_MIN, urgencyOf, type Urgency } from '@/lib/scoring'
import { pages, type PageId } from '@/pages'

type HomePageProps = {
  onNavigate: (page: PageId) => void
  onOpenCve: (cveId: string) => void
  onOpenUrgency: (level: Urgency) => void
}

// Quick actions card: one button per function of the app.
const quickActions: PageId[] = ['queue', 'sprint', 'analyse', 'timing', 'exposure', 'scores']
const TOP_COUNT = 5

export function HomePage({ onNavigate, onOpenCve, onOpenUrgency }: HomePageProps) {
  const [ranking, setRanking] = useState<PlannerRanking | null>(null)
  const [error, setError] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    getPlannerRanking(controller.signal)
      .then(setRanking)
      .catch(() => {
        if (!controller.signal.aborted) setError(true)
      })
    return () => controller.abort()
  }, [])

  const topItems = ranking?.vulnerabilities.slice(0, TOP_COUNT) ?? []
  const bandCounts = useMemo(() => {
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 }
    for (const row of ranking?.vulnerabilities ?? []) counts[urgencyOf(row.risk_score)] += 1
    return counts
  }, [ranking])
  const asOf = ranking?.vulnerabilities[0]?.data_as_of

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <section className="flex flex-col gap-2">
        <h2 className="text-2xl font-semibold tracking-tight">Know what to fix first</h2>
        <p className="text-muted-foreground">
          {ranking
            ? `${ranking.count.toLocaleString()} ranked CVEs${asOf ? ` · data as of ${asOf}` : ''}`
            : error
              ? 'Ranking feed unavailable. Start the API and verify the ranking file.'
              : 'Checking ranking feed…'}
        </p>
        <ProvisionalNote synthetic={ranking?.synthetic} />
      </section>

      <section aria-label="CVEs by urgency" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {URGENCY_LEVELS.map((level) => (
          <Card key={level} size="sm" className="transition-colors hover:ring-primary/40">
            <button type="button" onClick={() => onOpenUrgency(level)} className="w-full rounded-xl text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/50">
              <CardHeader>
                <CardDescription><UrgencyBadge score={URGENCY_MIN[level] / 100} /></CardDescription>
                <CardTitle className="text-2xl font-semibold tabular-nums">
                  {ranking ? bandCounts[level].toLocaleString() : '—'}
                </CardTitle>
              </CardHeader>
            </button>
          </Card>
        ))}
      </section>

      <Card>
        <CardHeader>
          <CardTitle>Top priorities</CardTitle>
          <CardDescription>Composite priority, 0–100. Open a CVE to see why.</CardDescription>
        </CardHeader>
        <CardContent>
          {topItems.length ? (
            <ul className="flex flex-col">
              {topItems.map((item, index) => (
                <li key={item.cve_id} className="flex flex-col">
                  {index > 0 && <Separator />}
                  <button
                    type="button"
                    onClick={() => onOpenCve(item.cve_id)}
                    aria-label={`Open details for ${item.cve_id}`}
                    className="-mx-2 flex items-center justify-between gap-4 rounded-md px-2 py-3 text-left outline-none transition-colors hover:bg-muted/60 focus-visible:ring-3 focus-visible:ring-ring/50"
                  >
                    <span className="flex min-w-0 flex-col gap-0.5">
                      <span className="truncate font-mono font-medium">{item.cve_id}</span>
                      <span className="truncate text-sm text-muted-foreground">
                        {item.summary ?? `CVSS ${formatCvss(item.cvss_base_score)} · EPSS ${formatEpss(item.epss_score)}`}
                      </span>
                    </span>
                    <PriorityScore score={item.risk_score} className="shrink-0" />
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <div className="flex flex-col items-center gap-3 py-8 text-center text-muted-foreground">
              <span className="grid size-10 place-items-center rounded-full bg-muted">
                <Database className="size-5" />
              </span>
              <p>{error ? 'Ranking feed unavailable.' : ranking ? 'The ranking contains no CVEs.' : 'Loading current priorities…'}</p>
            </div>
          )}
        </CardContent>
        <CardFooter>
          <Button variant="outline" onClick={() => onNavigate('queue')}>
            See full priority queue <ArrowRight data-icon="inline-end" />
          </Button>
        </CardFooter>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Quick actions</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-2">
          {quickActions.map((page) => {
            const Icon = pages[page].icon
            return (
              <Button key={page} variant="outline" onClick={() => onNavigate(page)}>
                {Icon && <Icon data-icon="inline-start" />}
                {pages[page].title}
              </Button>
            )
          })}
        </CardContent>
      </Card>
    </div>
  )
}
