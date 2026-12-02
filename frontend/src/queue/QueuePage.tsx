import { useDeferredValue, useEffect, useMemo, useState } from 'react'
import { ArrowDownToLine, CircleAlert, Search } from 'lucide-react'
import {
  downloadPlannerRanking,
  getPlannerRanking,
  type PlannerCandidate,
  type PlannerRanking,
} from '@/api/queue'
import { PriorityScore } from '@/components/PriorityScore'
import { ProvisionalNote } from '@/components/ProvisionalNote'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { plainMessage, URGENCY_LEVELS } from '@/lib/scoring'
import { CveDetail } from './CveDetail'
import { filterRanking, searchText, type UrgencyFilter } from './filter'
import { SignalChips } from './SignalChips'

const PAGE_SIZE = 25
const FILTERS: UrgencyFilter[] = ['All', ...URGENCY_LEVELS]

function saveCsv(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  URL.revokeObjectURL(url)
}

function Affected({ pairs }: { pairs: PlannerCandidate['affected'] }) {
  if (!pairs?.length) return null
  const [vendor, product] = pairs[0]
  return (
    <Badge
      variant="secondary"
      className="max-w-64 justify-start"
      title={pairs.map((pair) => pair.join(' / ')).join(', ')}
    >
      <span className="truncate">{vendor} / {product}</span>
      {pairs.length > 1 && <span className="text-muted-foreground">+{pairs.length - 1}</span>}
    </Badge>
  )
}

function RankingRows({ candidates, onSelect }: { candidates: PlannerCandidate[]; onSelect: (cveId: string) => void }) {
  return (
    <Table className="[&_td]:py-3 [&_td:first-child]:pl-4 [&_td:last-child]:pr-4 [&_th:first-child]:pl-4 [&_th:last-child]:pr-4">
      <TableHeader>
        <TableRow>
          <TableHead className="w-16">Rank</TableHead>
          <TableHead>Priority</TableHead>
          <TableHead>Vulnerability</TableHead>
          <TableHead>Key signals</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {candidates.map((candidate) => (
          <TableRow key={candidate.cve_id} className="cursor-pointer" onClick={() => onSelect(candidate.cve_id)}>
            <TableCell className="tabular-nums text-muted-foreground">{candidate.model_rank}</TableCell>
            <TableCell><PriorityScore score={candidate.risk_score} /></TableCell>
            {/* w-full with max-w-0 lets the one-line summary truncate instead of widening the table. */}
            <TableCell className="w-full max-w-0 min-w-64">
              <div className="flex min-w-0 flex-col items-start gap-1">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    className="rounded-sm font-mono font-medium underline decoration-muted-foreground/40 underline-offset-4 outline-none hover:decoration-foreground focus-visible:ring-3 focus-visible:ring-ring/50"
                    onClick={(event) => { event.stopPropagation(); onSelect(candidate.cve_id) }}
                    aria-label={`Open details for ${candidate.cve_id}`}
                  >
                    {candidate.cve_id}
                  </button>
                  <Affected pairs={candidate.affected} />
                </div>
                {candidate.summary && (
                  <p className="w-full truncate text-sm text-muted-foreground" title={candidate.summary}>
                    {candidate.summary}
                  </p>
                )}
              </div>
            </TableCell>
            <TableCell className="min-w-72 whitespace-normal"><SignalChips candidate={candidate} /></TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

// initialCveId opens that CVE's detail straight away (used by the Home top list).
export function QueuePage({ initialCveId = null, initialUrgency = 'All' }: { initialCveId?: string | null; initialUrgency?: UrgencyFilter } = {}) {
  const [ranking, setRanking] = useState<PlannerRanking | null>(null)
  const [selectedCveId, setSelectedCveId] = useState<string | null>(initialCveId)
  const [search, setSearch] = useState('')
  const [urgency, setUrgency] = useState<UrgencyFilter>(initialUrgency)
  const [page, setPage] = useState(0)
  const [loading, setLoading] = useState(true)
  const [downloading, setDownloading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    setLoading(true)
    setError(null)
    getPlannerRanking(controller.signal)
      .then(setRanking)
      .catch((reason: unknown) => {
        if (!controller.signal.aborted) {
          setError(reason instanceof Error ? reason.message : 'Could not load the priority queue.')
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [])

  async function handleDownload() {
    setDownloading(true)
    setError(null)
    try {
      const csv = await downloadPlannerRanking()
      saveCsv(csv, ranking?.ranking_file ?? 'vesper_current_ranking.csv')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Could not download the ranking CSV.')
    } finally {
      setDownloading(false)
    }
  }

  const indexed = useMemo(
    () => (ranking?.vulnerabilities ?? []).map((row) => ({ row, text: searchText(row) })),
    [ranking],
  )
  const deferredSearch = useDeferredValue(search)
  const filtered = useMemo(() => filterRanking(indexed, deferredSearch, urgency), [indexed, deferredSearch, urgency])
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const currentPage = Math.min(page, totalPages - 1)
  const visible = filtered.slice(currentPage * PAGE_SIZE, (currentPage + 1) * PAGE_SIZE)
  const selectedCandidate = ranking?.vulnerabilities.find((candidate) => candidate.cve_id === selectedCveId)

  if (selectedCandidate) {
    return <CveDetail key={selectedCandidate.cve_id} candidate={selectedCandidate} onBack={() => setSelectedCveId(null)} />
  }

  return (
    <section className="mx-auto flex w-full max-w-7xl flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h2 className="text-2xl font-semibold tracking-tight">What to fix first</h2>
          <p className="text-muted-foreground">
            {ranking ? `${ranking.count.toLocaleString()} CVEs, highest Composite priority first.` : 'Highest Composite priority first.'}
          </p>
          {ranking && <ProvisionalNote synthetic={ranking.synthetic} />}
        </div>
        <Button variant="outline" onClick={handleDownload} disabled={loading || downloading || !ranking}>
          <ArrowDownToLine data-icon="inline-start" />
          {downloading ? 'Preparing CSV…' : 'Download full ranking CSV'}
        </Button>
      </div>

      {error && (
        <Alert variant="destructive">
          <CircleAlert />
          <AlertTitle>{ranking ? 'Download failed' : 'Could not load the priority queue'}: {plainMessage(error)}</AlertTitle>
          <AlertDescription>Confirm the API is running and the current ranking CSV has been generated.</AlertDescription>
        </Alert>
      )}

      {loading ? (
        <p role="status" className="text-muted-foreground">Loading current ranking…</p>
      ) : !ranking ? null : (
        <>
          <div className="flex flex-wrap items-center gap-3">
            <label className="relative flex min-w-64 flex-1 items-center">
              <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 size-4 text-muted-foreground" />
              <Input
                type="search"
                className="bg-background pl-8"
                aria-label="Search by CVE ID, vendor, product or summary"
                placeholder="Search CVE ID, vendor, product or summary"
                value={search}
                onChange={(event) => { setSearch(event.target.value); setPage(0) }}
              />
            </label>
            <div role="group" aria-label="Filter by urgency" className="flex flex-wrap gap-1.5">
              {FILTERS.map((level) => (
                <Button
                  key={level}
                  size="sm"
                  variant={urgency === level ? 'default' : 'outline'}
                  className="rounded-full"
                  aria-pressed={urgency === level}
                  onClick={() => { setUrgency(level); setPage(0) }}
                >
                  {level}
                </Button>
              ))}
            </div>
          </div>

          {filtered.length === 0 ? (
            <p className="py-10 text-center text-muted-foreground">
              {ranking.vulnerabilities.length ? 'No CVEs match this search and filter.' : 'The ranking is available but contains no CVEs.'}
            </p>
          ) : (
            <Card className="py-0">
              <RankingRows candidates={visible} onSelect={setSelectedCveId} />
            </Card>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-muted-foreground">
            <span>
              {filtered.length ? `${currentPage * PAGE_SIZE + 1}–${currentPage * PAGE_SIZE + visible.length}` : '0'} of {filtered.length.toLocaleString()} CVEs
            </span>
            <div className="flex items-center gap-2">
              <Button variant="outline" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Previous</Button>
              <span>{currentPage + 1} / {totalPages}</span>
              <Button variant="outline" disabled={currentPage + 1 >= totalPages} onClick={() => setPage(currentPage + 1)}>Next</Button>
            </div>
          </div>
        </>
      )}
    </section>
  )
}
