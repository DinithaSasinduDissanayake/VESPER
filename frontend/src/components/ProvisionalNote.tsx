// A calm marker for the provisional ranking: a small badge that opens the full caveat.
import { Info } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { PROVISIONAL_TEXT } from '@/lib/scoring'

export function ProvisionalNote({ synthetic = false }: { synthetic?: boolean }) {
  return (
    <Collapsible className="flex flex-col items-start gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline" asChild>
          <CollapsibleTrigger title={PROVISIONAL_TEXT} className="cursor-pointer outline-none">
            <Info aria-hidden="true" data-icon="inline-start" /> Provisional ranking
          </CollapsibleTrigger>
        </Badge>
        {synthetic && <Badge className="bg-amber-300 text-black">Sample (synthetic) data</Badge>}
      </div>
      <CollapsibleContent>
        <p className="max-w-[70ch] rounded-lg bg-muted px-3 py-2 text-sm text-muted-foreground">{PROVISIONAL_TEXT}</p>
      </CollapsibleContent>
    </Collapsible>
  )
}
