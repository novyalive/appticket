// The step of a sign-in with a password given by someone else: the agent, whose password was right, chooses
// one of their own, and is signed in then.
import { useEffect, useId, useRef, useState, type FormEvent } from 'react'
import { choosePassword } from './api/client'
import { useI18n } from './i18n/context'
import { LanguageSwitcher } from './i18n/LanguageSwitcher'
import { invalidPassword, minPasswordLength, type InvalidPassword } from './newPassword'
import { InvalidPasswordProblem, NewPasswordFields } from './NewPasswordFields'
import { StepProblem } from './StepProblem'
import { ThemeSwitcher } from './ThemeSwitcher'
import { useAction } from './useAction'
import { WaitingButton } from './WaitingButton'

export function ChoosePassword({ email, onDone, onEnded, onBack }: {
  /** The address typed with the password, which a password manager keeps the new one for. */
  email: string
  /** The password is chosen, and the session open: resolves once the page has moved on. */
  onDone: () => Promise<void>
  /** The sign-in is no longer under way: it starts again. */
  onEnded: () => void
  onBack: () => void
}) {
  const { t } = useI18n()
  const action = useAction(onEnded)
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const [invalid, setInvalid] = useState<InvalidPassword>(null)
  const id = useId()
  const first = useRef<HTMLInputElement>(null)

  // The page before had the keyboard, and is gone: it goes on here, where what is asked is read out with
  // the field.
  useEffect(() => first.current?.focus(), [])

  function submit(event: FormEvent) {
    event.preventDefault()
    const problem = invalidPassword(next, repeat)
    setInvalid(problem)
    if (problem) action.clear()
    else void action.run(async () => {
      await choosePassword(next)
      await onDone()
    })
  }

  return (
    <form className="sign-in" aria-labelledby={`${id}-title`} onSubmit={submit}>
      <h1 id={`${id}-title`}>{t('signIn.choose.title')}</h1>
      <p id={`${id}-why`}>{t('signIn.choose.why')}</p>
      <label>
        {t('signIn.email')}
        <input type="email" autoComplete="username" readOnly value={email} />
      </label>
      <NewPasswordFields next={next} repeat={repeat} onNext={setNext} onRepeat={setRepeat} first={first}
        why={`${id}-why`} hint={t('account.passwordRule', { count: minPasswordLength })} />
      <InvalidPasswordProblem invalid={invalid} />
      <StepProblem error={action.error} />
      <WaitingButton type="submit" busy={action.busy}>{t('signIn.choose.submit')}</WaitingButton>
      <button type="button" className="quiet" onClick={onBack}>{t('signIn.choose.back')}</button>
      <div className="preferences">
        <LanguageSwitcher />
        <ThemeSwitcher />
      </div>
    </form>
  )
}
