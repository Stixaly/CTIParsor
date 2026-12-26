// The requests in flight, by key.  A mutation only remembers its last call, so its
// `variables` cannot tell whether an earlier row's request is still running once
// another row has started one (#1649, #1660).

import { useCallback, useRef, useState } from 'react'

export interface InFlight {
  /** The keys in flight, for the view (a disabled button). */
  keys: ReadonlySet<string>
  /** Take `key` at the click; false when it is already taken, before any render. */
  begin: (key: string) => boolean
  /** Free `key` once its request is settled. */
  end: (key: string) => void
}

export function useInFlight(): InFlight {
  const taken = useRef(new Set<string>())
  const [keys, setKeys] = useState<ReadonlySet<string>>(new Set())
  const begin = useCallback((key: string) => {
    if (taken.current.has(key)) return false
    taken.current.add(key)
    setKeys(new Set(taken.current))
    return true
  }, [])
  const end = useCallback((key: string) => {
    taken.current.delete(key)
    setKeys(new Set(taken.current))
  }, [])
  return { keys, begin, end }
}
