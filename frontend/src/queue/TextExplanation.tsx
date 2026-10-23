// "Why this score" for the CVE detail page: scores the NVD description live with
// Component A and reuses the Analyse page's result and explanation views.
import { useEffect, useState } from 'react'
import { CircleAlert, LoaderCircle, ServerOff, WifiOff } from 'lucide-react'
import { ApiUnreachableError, MAX_TEXT_LENGTH, ModelUnavailableError, scoreText, type TextScore } from '@/api/aText'
import { Explanation } from '@/analyse/Explanation'
import { ScoreResult } from '@/analyse/ScoreResult'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'

type State =
  | { kind: 'loading' }
  | { kind: 'done'; result: TextScore }
  | { kind: 'error'; error: unknown }

export function TextExplanationView({ state, description }: { state: State; description: string }) {
  if (state.kind === 'loading') {
    return (
      <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
        <LoaderCircle className="size-4 animate-spin" /> Scoring the description…
      </p>
    )
  }
  if (state.kind === 'error') {
    const { error } = state
    const [Icon, title, detail] =
      error instanceof ModelUnavailableError
        ? [ServerOff, 'The text model is not available', error.message]
        : error instanceof ApiUnreachableError
          ? [WifiOff, 'Cannot reach the VESPER API', 'The live explanation could not be loaded.']
          : [CircleAlert, 'Live explanation failed', error instanceof Error ? error.message : String(error)]
    return (
      <Alert>
        <Icon />
        <AlertTitle>{title}</AlertTitle>
        <AlertDescription>{detail} The ranking values above are unaffected.</AlertDescription>
      </Alert>
    )
  }
  return (
    <div
      className={state.result.status === 'available' ? 'grid items-start gap-6 lg:grid-cols-[20rem_1fr]' : 'max-w-2xl'}
    >
      <ScoreResult result={state.result} />
      <Explanation result={state.result} original={description} />
    </div>
  )
}

export function TextExplanation({ description }: { description: string }) {
  const text = description.slice(0, MAX_TEXT_LENGTH)
  const [state, setState] = useState<State>({ kind: 'loading' })

  useEffect(() => {
    const controller = new AbortController()
    setState({ kind: 'loading' })
    scoreText(text, controller.signal)
      .then((result) => setState({ kind: 'done', result }))
      .catch((error: unknown) => {
        if (!controller.signal.aborted) setState({ kind: 'error', error })
      })
    return () => controller.abort()
  }, [text])

  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-col gap-1">
        <h3 className="text-lg font-medium">Text signal (A) — live explanation</h3>
        <p className="text-sm text-muted-foreground">
          Why this score: the NVD description scored now by the current text model. The live score may differ from
          the Text signal (A) value stored in the ranking.
        </p>
      </div>
      <TextExplanationView state={state} description={text} />
    </section>
  )
}
