// One CVE with all four signals: summary first, evidence next, provenance last.
import { useEffect, useState } from 'react'
import { ArrowLeft, ChevronDown, CircleCheck, ExternalLink, ShieldAlert } from 'lucide-react'
import { getCveDetails, type PlannerCandidate, type VulnerabilityFacts } from '@/api/queue'
import { PriorityBar } from '@/components/PriorityScore'
import { UrgencyBadge } from '@/components/UrgencyBadge'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { useComponentCDetails } from '@/exposure/data'
import { ExposureSection } from '@/exposure/ExposureSection'
import { displayScore, formatCvss, formatEpss, formatScore, plainMessage, priorityReasons, PROVISIONAL_TEXT, signalValue } from '@/lib/scoring'
import { TextSignalCard } from './TextSignalCard'
import { TimingSignalCard } from './TimingSignalCard'

type CveDetailProps = {
  candidate: PlannerCandidate
  onBack: () => void
}

// NVD text often carries hard line breaks and runs of blank lines; keep paragraph
// breaks but collapse the rest so the card has no large empty gaps.
function descriptionParagraphs(description: string) {
  const paragraphs = description
    .split(/\n\s*\n/)
    .map((paragraph) => paragraph.replace(/\s+/g, ' ').trim())
    .filter(Boolean)
  return paragraphs.length ? paragraphs : ['No description is recorded in the local NVD snapshot.']
}

function formatDate(value: string) {
  const parsed = new Date(value)
  return Number.isNaN(parsed.valueOf()) ? value : parsed.toLocaleDateString()
}

function RiskSummary({ candidate }: { candidate: PlannerCandidate }) {
  return (
    <Card>
      <CardHeader>
        <CardDescription>Executive risk summary</CardDescription>
        <CardTitle>
          <h2 className="font-mono text-2xl font-semibold tracking-tight">{candidate.cve_id}</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="grid gap-6 md:grid-cols-[16rem_minmax(0,1fr)]">
        <div className="flex flex-col gap-2">
          <p className="text-sm text-muted-foreground">Composite priority</p>
          <p className="flex items-baseline gap-2">
            <span className="text-5xl font-semibold tracking-tight tabular-nums">{displayScore(candidate.risk_score)}</span>
            <span className="text-muted-foreground">/ 100</span>
          </p>
          <PriorityBar score={candidate.risk_score} className="h-1.5" />
          <div className="flex flex-wrap gap-2">
            <UrgencyBadge score={candidate.risk_score} />
            <Badge variant="outline">Rank #{candidate.model_rank}</Badge>
            <Badge variant="outline" title={PROVISIONAL_TEXT}>Provisional</Badge>
          </div>
          <div className="flex flex-wrap gap-2">
            <Badge variant="secondary">CVSS {formatCvss(candidate.cvss_base_score)}</Badge>
            <Badge variant="secondary">EPSS {formatEpss(candidate.epss_score)}</Badge>
          </div>
        </div>
        <div className="flex flex-col gap-2">
          <h3 className="font-medium">Why this CVE is prioritized</h3>
          <ul className="flex flex-col gap-2">
            {priorityReasons(candidate).map((reason) => (
              <li key={reason} className="flex items-start gap-2">
                <CircleCheck aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-primary" />
                <span>{reason}</span>
              </li>
            ))}
          </ul>
        </div>
      </CardContent>
    </Card>
  )
}

function FactsView({ facts }: { facts: VulnerabilityFacts }) {
  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle>Description</CardTitle>
          <CardDescription>Published {formatDate(facts.published_at)}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col items-start gap-2">
          {descriptionParagraphs(facts.description).map((paragraph, index) => (
            <p key={index} className="max-w-[80ch] text-base leading-7 break-words">{paragraph}</p>
          ))}
          <Button variant="link" className="px-0" asChild>
            <a
              href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(facts.cve_id)}`}
              target="_blank"
              rel="noreferrer"
            >
              Open NVD record <ExternalLink data-icon="inline-end" />
            </a>
          </Button>
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Affected products</CardTitle>
            <CardDescription>{facts.affected.length} vendor and product entries from NVD</CardDescription>
          </CardHeader>
          <CardContent>
            {facts.affected.length ? (
              <div className="flex max-h-64 flex-col gap-2 overflow-y-auto">
                {facts.affected.map(([vendor, product], index) => (
                  <div key={`${vendor}-${product}-${index}`} className="grid grid-cols-[minmax(0,0.7fr)_minmax(0,1.3fr)] gap-3 rounded-md bg-muted/50 px-3 py-2 text-sm">
                    <span className="break-words font-medium">{vendor}</span>
                    <span className="break-words text-muted-foreground">{product}</span>
                  </div>
                ))}
              </div>
            ) : <p className="text-sm text-muted-foreground">No affected product configuration is recorded.</p>}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Weaknesses</CardTitle>
            <CardDescription>CWE identifiers supplied with the NVD record</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            {facts.cwe_ids.length ? facts.cwe_ids.map((cwe) => (
              <Badge key={cwe} variant="outline">{cwe}</Badge>
            )) : <p className="text-sm text-muted-foreground">No CWE identifiers are recorded.</p>}
          </CardContent>
        </Card>
      </div>
    </>
  )
}

function ProvenanceDetails({ candidate, facts }: { candidate: PlannerCandidate; facts: VulnerabilityFacts | null }) {
  const rows: [string, string | null | undefined][] = [
    ['Composite priority (raw 0–1)', candidate.risk_score.toFixed(3)],
    ['Signals used', candidate.signals_used === null ? null : `${candidate.signals_used} of 5`],
    ['Ranking method', candidate.ranking_model],
    ['Ranking status', candidate.model_selection_status?.replaceAll('_', ' ')],
    ['Ranking data as of', candidate.data_as_of],
    ['Text signal score file date', candidate.snapshot_date_a],
    ['Exploit timing snapshot', candidate.snapshot_date_b],
    ['Structural relationships snapshot', candidate.snapshot_date_c],
    ['CVSS baseline snapshot', candidate.baseline_snapshot_date],
    ['EPSS date', candidate.epss_date],
    ['CVSS version', facts?.cvss_version],
    ['CVSS vector', facts?.cvss_vector],
    ['NVD status', facts?.nvd_status],
    ['NVD last modified', facts && formatDate(facts.last_modified_at)],
    ['Local NVD snapshot', facts && formatDate(facts.snapshot_date)],
  ]
  return (
    <Collapsible className="rounded-xl border bg-card p-3">
      <CollapsibleTrigger asChild>
        <Button variant="ghost" className="group/prov w-full justify-start">
          <ChevronDown data-icon="inline-start" className="transition-transform group-data-[state=closed]/prov:-rotate-90" />
          Model &amp; provenance details
        </Button>
      </CollapsibleTrigger>
      <CollapsibleContent className="flex flex-col gap-4 px-3 pt-3 pb-1 text-sm">
        <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {rows.map(([label, value]) => (
            <div key={label} className="min-w-0">
              <dt className="text-muted-foreground">{label}</dt>
              <dd className="font-medium break-all">{value || 'Unavailable'}</dd>
            </div>
          ))}
        </dl>
        <div className="flex max-w-[80ch] flex-col gap-2 text-muted-foreground">
          <p>{PROVISIONAL_TEXT}</p>
          <p>CVE facts come from the local NVD snapshot. Live text and timing results are computed now. The structural panel uses its own saved snapshot, which may differ from the one behind the ranking value.</p>
        </div>
      </CollapsibleContent>
    </Collapsible>
  )
}

export function CveDetail({ candidate, onBack }: CveDetailProps) {
  const structural = useComponentCDetails(candidate.cve_id)
  const [facts, setFacts] = useState<VulnerabilityFacts | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    const controller = new AbortController()
    setFacts(null)
    setError(null)
    setLoading(true)
    getCveDetails(candidate.cve_id, controller.signal)
      .then(setFacts)
      .catch((reason: unknown) => {
        if (!controller.signal.aborted) {
          setError(reason instanceof Error ? reason.message : 'Could not load CVE details.')
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [candidate.cve_id])

  const structuralValue = signalValue(candidate.score_c, candidate.status_c)

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-5">
      <Button variant="outline" className="self-start" onClick={onBack}>
        <ArrowLeft data-icon="inline-start" /> Back to priority queue
      </Button>

      <RiskSummary candidate={candidate} />

      {loading ? (
        <Card role="status">
          <CardContent className="text-muted-foreground">Loading NVD details…</CardContent>
        </Card>
      ) : error ? (
        <Alert>
          <ShieldAlert />
          <AlertTitle>NVD details could not be loaded.</AlertTitle>
          <AlertDescription>
            <p>{plainMessage(error)}</p>
            <p>The ranking row is real; descriptive details require the local processed NVD file at data/processed/vulnerabilities.parquet.</p>
          </AlertDescription>
        </Alert>
      ) : facts ? (
        <FactsView facts={facts} />
      ) : null}

      <div className="grid items-start gap-4 lg:grid-cols-2">
        <TextSignalCard candidate={candidate} description={facts?.description ?? null} />
        <TimingSignalCard candidate={candidate} facts={facts} />
      </div>

      <ExposureSection
        key={candidate.cve_id}
        resource={structural}
        headerNote={
          <Badge variant="outline" title={candidate.reason_c ?? 'Structural relationships value used in the current ranking'}>
            Ranking value {formatScore(structuralValue)}{structuralValue === null ? '' : ' / 100'}
          </Badge>
        }
      />

      <ProvenanceDetails candidate={candidate} facts={facts} />
    </div>
  )
}
