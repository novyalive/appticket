// A code of two-step sign-in as it is typed, at a sign-in and in the account: one of the app, or a recovery code when
// the agent says so.
import { useRef, useState } from 'react'
import { Refused } from './api/client'
import type { useAction } from './useAction'

/** `startsWithRecovery`: where the codes of the app cannot be checked. */
export function useCodeField(action: ReturnType<typeof useAction>, startsWithRecovery = false) {
  const [recovery, setRecovery] = useState(startsWithRecovery)
  const [code, setCode] = useState('')
  const ref = useRef<HTMLInputElement>(null)
  return {
    /** For `CodeField`. */
    field: { ref, recovery, code, onCode: setCode },
    recovery,
    code,
    /** Whether the code refused was a recovery code, which is said in words of its own. */
    wrongRecovery: recovery && action.error instanceof Refused && action.error.code === 'wrong_code',
    /** Asks for the other kind, with nothing typed and nothing said of the one before. */
    switchKind: () => {
      setRecovery(!recovery)
      setCode('')
      action.clear()
      // The field is another one: the keyboard goes to it once it is there.
      requestAnimationFrame(() => ref.current?.focus())
    },
    /** After a refusal: the next code is typed in the place of the one there. */
    typeAgain: () => {
      ref.current?.focus()
      ref.current?.select()
    },
  }
}
