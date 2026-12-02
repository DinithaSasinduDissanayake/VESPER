// Text signal on the CVE detail view: the ranking value, plus the live word
// explainer when the text model answers. Any failure falls back to the value alone.
import { useEffect, useState } from 'react'
import { ChevronDown, FileText } from 'lucide-react'
import { Explanation } from '@/analyse/Explanation'
import { MAX_TEXT_LENGTH, scoreText, type TextScore } from '@/api/aText'
import type { PlannerCandidate } from '@/api/queue'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { formatScore } from '@/lib/scoring'
import { SignalSummary } from './SignalSummary'

type Live = { state: 'idle' | 'loading' | 'unavailable' } | { state: 'done'; result: TextScore; text: string }
type Answer = Exclude<Live, { state: 'idle' | 'loading' }> & { source: string }

function useLiveTextScore(description: string | null): Live {
  // Word positions in the answer refer to exactly the text that was sent.
  const text = description?.slice(0, MAX_TEXT_LENGTH) ?? ''
  const [answer, setAnswer] = useState<Answer | null>(null)
  useEffect(() => {
    if (!text.trim()) return
    const controller = new AbortController()
    scoreText(text, controller.signal)
      .then((result) => {
        if (!controller.signal.aborted) setAnswer({ state: 'done', result, text, source: text })
      })
      .catch(() => {
        if (!controller.signal.aborted) setAnswer({ state: 'unavailable', source: text })
      })
    return () => controller.abort()
  }, [text])
  if (!text.trim()) return { state: 'idle' }
  return answer?.source === text ? answer : { state: 'loading' }
}

export function TextSignalCard({ candidate, description }: { candidate: PlannerCandidate; description: string | null }) {
  const live = useLiveTextScore(description)
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><FileText aria-hidden="true" className="size-4 text-stream-text" /> Text signal</CardTitle>
        <CardDescription>What the wording of the description suggests. A ranking score, not a probability.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <SignalSummary score={candidate.score_a} status={candidate.status_a} reason={candidate.reason_a} note="Value used in the current ranking." />
        {live.state === 'loading' && <p role="status" className="text-sm text-muted-foreground">Loading the word explanation…</p>}
        {live.state === 'unavailable' && <p className="text-sm text-muted-foreground">The word explanation is not available right now.</p>}
        {live.state === 'done' && (live.result.status !== 'available' ? (
          <p className="text-sm text-muted-foreground">The live text model declined to score this description, so there is no word explanation.</p>
        ) : (
          <Collapsible className="flex min-w-0 flex-col gap-3">
            <CollapsibleTrigger asChild>
              <Button variant="outline" className="group/why h-auto self-start whitespace-normal">
                <ChevronDown data-icon="inline-start" className="transition-transform group-data-[state=closed]/why:-rotate-90" />
                Show highlighted words (live score {formatScore(live.result.ranking_score)}/100)
              </Button>
            </CollapsibleTrigger>
            <CollapsibleContent className="flex min-w-0 flex-col gap-2 overflow-x-auto">
              <p className="text-sm text-muted-foreground">Scored now from the local description, so it can differ from the ranking value.</p>
              <Explanation result={live.result} original={live.text} />
            </CollapsibleContent>
          </Collapsible>
        ))}
      </CardContent>
    </Card>
  )
}
