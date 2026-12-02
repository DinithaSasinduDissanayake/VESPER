// Static help page. Owner: the whole team.
import { UrgencyBadge } from '@/components/UrgencyBadge'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { URGENCY_LEVELS, URGENCY_MIN, type Urgency } from '@/lib/scoring'

const ranges: Record<Urgency, string> = { Critical: '85–100', High: '70–84', Medium: '45–69', Low: '0–44' }

const signals: [name: string, meaning: string][] = [
  ['Composite priority', 'The overall order of the queue. It combines the text, timing, structural, CVSS and EPSS signals that are available for a CVE, with equal weight. Each is first turned into a position within the ranked group.'],
  ['Text signal', 'How much the wording of a description resembles CVEs that were later actively exploited. It sorts CVEs; it is not a probability.'],
  ['Exploit timing', 'How soon a CVE is likely to be exploited compared with others. The live view also shows model estimates for 30, 90 and 365 days; these are estimates, not certainties.'],
  ['Structural relationships', 'How prominent a CVE is in the graph of vendors, products and weaknesses. A score of 97 means it ranks above about 97% of the scored CVEs. It does not mean a 97% chance of exploitation.'],
  ['CVSS', 'Technical severity from 0.0 to 10.0. It describes how bad an attack could be, not how likely it is.'],
  ['EPSS', 'A published estimate, shown as a percentage, of exploitation activity in the next 30 days.'],
]

export function ScoresPage() {
  return (
    <div className="flex max-w-3xl flex-col gap-4 leading-relaxed">
      <h2 className="text-2xl font-semibold tracking-tight">How scores work</h2>
      <p>Priority and signal scores are shown as whole numbers from 0 to 100. Higher means look at it sooner. The number is a ranking, not a probability.</p>

      <Card>
        <CardHeader><CardTitle>Urgency bands</CardTitle></CardHeader>
        <CardContent>
          <ul className="flex flex-col gap-2">
            {URGENCY_LEVELS.map((level) => (
              <li key={level} className="flex items-center gap-3">
                <UrgencyBadge score={URGENCY_MIN[level] / 100} />
                <span className="tabular-nums">{ranges[level]}</span>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-sm text-muted-foreground">Bands are a reading aid for Composite priority. They are not validated risk thresholds.</p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>The signals</CardTitle></CardHeader>
        <CardContent>
          <dl className="flex flex-col gap-4">
            {signals.map(([name, meaning]) => (
              <div key={name}>
                <dt className="font-medium">{name}</dt>
                <dd className="text-muted-foreground">{meaning}</dd>
              </div>
            ))}
          </dl>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>What to keep in mind</CardTitle></CardHeader>
        <CardContent className="flex flex-col gap-2 text-muted-foreground">
          <p>The ranking is provisional: it has not been trained or validated as a predictive model, and its signals come from snapshots with different dates.</p>
          <p>A missing signal stays missing and is left out of the combination. A real score of zero is still a value.</p>
          <p>Structural relationships are recorded associations, not your organisation's network or attack paths.</p>
          <p>The patch planner uses the ranking and an effort estimate based on CVSS severity, not measured patch time.</p>
        </CardContent>
      </Card>
    </div>
  )
}
