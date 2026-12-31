// Keeps the composer's unsent text on the core, so that it survives leaving the ticket, a reload or
// another device. The core clears it when the reply or the note is sent.
import { useCallback, useEffect, useRef, useState } from 'react'
import { Refused, saveDraft, Unauthorized, type DraftMode } from './api/client'

/** How long typing pauses before the draft is saved. */
const saveDelay = 1000

export interface DraftValue {
  mode: DraftMode
  body: string
}

export type SaveState =
  | { kind: 'saving' }
  | { kind: 'saved' }
  | { kind: 'failed'; error: unknown }
  | null

const same = (a: DraftValue | null, b: DraftValue) => a !== null && a.mode === b.mode && a.body === b.body

export interface DraftKeeper {
  saveState: SaveState
  /** The agent changed the text or the mode: it is saved once typing pauses. */
  changed: (value: DraftValue) => void
  /** Saves now what is waiting, e.g. when the composer loses the focus. */
  flush: () => void
  /**
   * Saves now what is waiting, then saves nothing more while the text is sent, until `known` says
   * that it was or `release` that it was not: a save that landed after it would bring the sent text
   * back as a draft. What the core already has is saved once more, which is how it says that a passage
   * was removed from it meanwhile. Resolves once no save is on its way, whether they succeeded or not:
   * with false when one was refused for that, as the text would bring the passage back.
   */
  hold: () => Promise<boolean>
  /** Whether it is held: what is being sent. */
  held: boolean
  /** The text was not sent: what changed meanwhile is saved. */
  release: () => void
  /**
   * The core already holds this: it was loaded, saved by accepting a proposal, or cleared by sending.
   * `removals` is what the core said with it; none for one there is no more.
   */
  known: (value: DraftValue, removals?: number) => void
}

/**
 * Saves the draft of ticket `number`, debounced, and once more when the ticket or the page is left.
 * `onOutdated` is told when a passage was removed from the draft since it was read: it has to be read
 * again, and nothing written before is saved.
 */
export function useDraftKeeper(number: number, onSignedOut: () => void, onOutdated: () => void): DraftKeeper {
  const [saveState, setSaveState] = useState<SaveState>(null)
  // What the core holds, as far as this page knows; null until the draft has been loaded.
  const saved = useRef<DraftValue | null>(null)
  // How many times passages had been removed from the draft when it was read.
  const removals = useRef(0)
  // The last save was refused, as a passage was removed from the draft since.
  const outdated = useRef(false)
  // What waits to be saved.
  const pending = useRef<DraftValue | null>(null)
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  // Saves run one after another, so that an older text never lands after a newer one.
  const queue = useRef<Promise<void>>(Promise.resolve())

  // While the text is sent nothing is saved, also when the ticket or the page is left; the state
  // is the same, for what is shown.
  const holding = useRef(false)
  const [held, setHeld] = useState(false)

  const save = useCallback((keepalive: boolean, evenIfSame = false) => {
    clearTimeout(timer.current)
    if (holding.current) return
    const next = pending.current ?? (evenIfSame && saved.current?.body ? saved.current : null)
    pending.current = null
    if (!next) return
    queue.current = queue.current.then(async () => {
      if (outdated.current || (!evenIfSame && same(saved.current, next))) return
      setSaveState({ kind: 'saving' })
      try {
        await saveDraft(number, next.mode, next.body, removals.current, keepalive)
        saved.current = next
        // Without a text there is no draft any more, and the next one is another.
        if (!next.body.trim()) removals.current = 0
        setSaveState(next.body ? { kind: 'saved' } : null)
      } catch (error) {
        if (error instanceof Unauthorized) onSignedOut()
        else {
          setSaveState({ kind: 'failed', error })
          if (error instanceof Refused && error.code === 'passage_removed_from_draft') {
            outdated.current = true
            onOutdated()
          }
        }
      }
    })
  }, [number, onSignedOut, onOutdated])

  const changed = useCallback((value: DraftValue) => {
    pending.current = value
    clearTimeout(timer.current)
    timer.current = setTimeout(() => save(false), saveDelay)
  }, [save])

  const flush = useCallback(() => save(false), [save])

  const hold = useCallback(async () => {
    save(false, true)
    holding.current = true
    setHeld(true)
    // One not read again since, as when that failed, is asked for once more.
    if (outdated.current) onOutdated()
    await queue.current
    return !outdated.current
  }, [save, onOutdated])

  const release = useCallback(() => {
    holding.current = false
    setHeld(false)
    save(false)
  }, [save])

  const known = useCallback((value: DraftValue, removed = 0) => {
    outdated.current = false
    removals.current = removed
    holding.current = false
    setHeld(false)
    clearTimeout(timer.current)
    pending.current = null
    saved.current = value
    setSaveState(value.body ? { kind: 'saved' } : null)
  }, [])

  useEffect(() => {
    // Leaving the page: the request has to outlive it.
    const leave = () => save(true)
    window.addEventListener('pagehide', leave)
    return () => {
      window.removeEventListener('pagehide', leave)
      // Leaving the ticket: what was typed in the last second is saved too.
      save(false)
    }
  }, [save])

  return { saveState, changed, flush, hold, held, release, known }
}
