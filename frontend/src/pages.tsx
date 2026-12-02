import {
  CalendarDays,
  CircleQuestionMark,
  FileSearch,
  House,
  ListChecks,
  Radar,
  Timer,
  type LucideIcon,
} from 'lucide-react'

export type PageId = 'home' | 'queue' | 'timing' | 'exposure' | 'sprint' | 'analyse' | 'scores'

type Page = {
  title: string
  icon?: LucideIcon
}

// One entry per page. TypeScript checks that every PageId has an entry.
export const pages: Record<PageId, Page> = {
  home: {
    title: 'Home',
    icon: House,
  },
  queue: {
    title: 'Priority queue',
    icon: ListChecks,
  },
  timing: {
    title: 'Exploit timing',
    icon: Timer,
  },
  exposure: {
    title: 'Structural lookup',
    icon: Radar,
  },
  sprint: {
    title: 'Sprint plan',
    icon: CalendarDays,
  },
  analyse: {
    title: 'Analyse a CVE',
    icon: FileSearch,
  },
  scores: {
    title: 'How scores work',
    icon: CircleQuestionMark,
  },
}

// The main sidebar menu, in order. "How scores work" sits in the sidebar footer.
export const navGroups: { label: string; pages: PageId[] }[] = [
  { label: 'Triage & Planning', pages: ['home', 'queue', 'sprint'] },
  { label: 'Analysis Tools', pages: ['analyse', 'timing', 'exposure'] },
]
