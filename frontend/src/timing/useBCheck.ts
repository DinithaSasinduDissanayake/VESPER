// The B API's answer for one CVE (GET /api/b/cve/{id}), for CVEs that are not in
// the demo JSON. One request per CVE per page load; a failed one is retried next time.
import { useEffect, useState } from 'react'
import { checkCve, type CveCheck } from '@/api/bSurvival'

const cache = new Map<string, Promise<CveCheck>>()

function load(cveId: string): Promise<CveCheck> {
  let request = cache.get(cveId)
  if (!request) {
    request = checkCve(cveId)
    request.catch(() => cache.delete(cveId))
    cache.set(cveId, request)
  }
  return request
}

export type BCheckState =
  | { status: 'idle' }
  | { status: 'loading' }
  | { status: 'ready'; data: CveCheck }
  | { status: 'error'; message: string }

export function useBCheck(cveId: string, enabled: boolean): BCheckState {
  const [state, setState] = useState<{
    id: string
    result: BCheckState
  } | null>(null)
  useEffect(() => {
    if (!enabled) return
    let live = true
    load(cveId).then(
      (data) => live && setState({ id: cveId, result: { status: 'ready', data } }),
      (error: unknown) =>
        live &&
        setState({
          id: cveId,
          result: {
            status: 'error',
            message: error instanceof Error ? error.message : String(error),
          },
        }),
    )
    return () => {
      live = false
    }
  }, [cveId, enabled])
  if (!enabled) return { status: 'idle' }
  return state?.id === cveId ? state.result : { status: 'loading' }
}
