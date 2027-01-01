// The new password typed twice, with the rule it follows: in the agent's account, and at a first sign-in.
import { useId, type Ref } from 'react'
import { useI18n } from './i18n/context'
import { minPasswordLength, type InvalidPassword } from './newPassword'

export function NewPasswordFields({ next, repeat, onNext, onRepeat, hint, why, first }: {
  next: string
  repeat: string
  onNext: (password: string) => void
  onRepeat: (password: string) => void
  /** What the rule asks for, and what the change does. */
  hint: string
  /** The element that says why a new password is asked for, read with the field that it starts with. */
  why?: string
  first?: Ref<HTMLInputElement>
}) {
  const { t } = useI18n()
  const id = useId()
  return (
    <>
      <label>
        {t('account.newPassword')}
        <input ref={first} type="password" autoComplete="new-password" required value={next}
          aria-describedby={why ? `${why} ${id}-hint` : `${id}-hint`} onChange={(e) => onNext(e.target.value)} />
      </label>
      <p className="hint" id={`${id}-hint`}>{hint}</p>
      <label>
        {t('account.repeatPassword')}
        <input type="password" autoComplete="new-password" required value={repeat}
          onChange={(e) => onRepeat(e.target.value)} />
      </label>
    </>
  )
}

/** What is wrong with what was typed, said before the core is asked. */
export function InvalidPasswordProblem({ invalid }: { invalid: InvalidPassword }) {
  const { t } = useI18n()
  if (invalid === null) return null
  return (
    <p className="error" role="alert">
      {invalid === 'short' ? t('account.tooShort', { count: minPasswordLength }) : t('account.mismatch')}
    </p>
  )
}
