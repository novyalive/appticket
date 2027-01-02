// The field of a code of two-step sign-in, at a sign-in and in the account.
import type { Ref } from 'react'
import { useI18n } from './i18n/context'

/** Two fields, not one that changes: a password manager and a phone's keyboard go by what each is. */
export function CodeField({ recovery, code, onCode, describedBy, ref }: {
  /** Whether it is for a recovery code, or for one of the app. */
  recovery: boolean
  code: string
  onCode: (code: string) => void
  describedBy: string
  ref?: Ref<HTMLInputElement>
}) {
  const { t } = useI18n()
  return recovery ? (
    <label key="recovery">
      {t('signIn.code.recovery')}
      <input ref={ref} className="code-typed" type="text" autoComplete="off" autoCapitalize="characters" spellCheck={false} required
        aria-describedby={describedBy} value={code} onChange={(e) => onCode(e.target.value)} />
    </label>
  ) : (
    <label key="app">
      {t('signIn.code.app')}
      <input ref={ref} className="code-typed" type="text" name="one-time-code" autoComplete="one-time-code" inputMode="numeric" required
        aria-describedby={describedBy} value={code} onChange={(e) => onCode(e.target.value)} />
    </label>
  )
}
