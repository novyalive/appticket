// What an agent who has forgotten their password does before signing in: asks for a link by e-mail, then
// chooses a new password on the page it opens.
import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { askPasswordLink, choosePasswordWithLink } from './api/client'
import { useI18n } from './i18n/context'
import { LanguageSwitcher } from './i18n/LanguageSwitcher'
import { invalidPassword, minPasswordLength, type InvalidPassword } from './newPassword'
import { InvalidPasswordProblem, NewPasswordFields } from './NewPasswordFields'
import { Problem } from './Problem'
import { StepProblem } from './StepProblem'
import { ThemeSwitcher } from './ThemeSwitcher'
import { useAction } from './useAction'
import { useKeyboardPlace } from './useKeyboardPlace'
import { WaitingButton } from './WaitingButton'

/** The card of each of these pages: its title, what it asks or says, then the preferences. */
function Panel({ title, titleId, onSubmit, children }: {
  title: string
  titleId: string
  onSubmit?: (event: FormEvent) => void
  children: ReactNode
}) {
  return (
    <main className="center">
      <form className="sign-in" aria-labelledby={titleId} onSubmit={onSubmit ?? ((event) => event.preventDefault())}>
        <h1 id={titleId} className="page-start" tabIndex={-1}>{title}</h1>
        {children}
        <div className="preferences">
          <LanguageSwitcher />
          <ThemeSwitcher />
        </div>
      </form>
    </main>
  )
}

/** Nobody is signed in on these pages, so that no answer says that they no longer are. */
const nobodySignedIn = () => undefined

/** Asks for the link, then says the same whoever's the e-mail is, as the core does. */
export function AskPasswordLink({ email, onEmail, onBack }: {
  /** As typed on the sign-in page, which has what is typed here in turn. */
  email: string
  onEmail: (email: string) => void
  onBack: () => void
}) {
  const { t, locale } = useI18n()
  const action = useAction(nobodySignedIn)
  const [sentTo, setSentTo] = useState<string | null>(null)
  const [refused, setRefused] = useState<'off' | 'unavailable' | null>(null)
  const id = useId()
  const placeKeyboard = useKeyboardPlace()
  const field = useRef<HTMLInputElement>(null)

  // The button pressed on the page before went with it.
  useEffect(() => field.current?.focus(), [])

  function submit(event: FormEvent) {
    event.preventDefault()
    const from = document.activeElement
    setRefused(null)
    void action.run(async () => {
      const outcome = await askPasswordLink(email, locale)
      if (outcome !== 'sent') return setRefused(outcome)
      setSentTo(email.trim())
      if (from) placeKeyboard(from, `${id}-sent`)
    })
  }

  if (sentTo !== null) {
    return (
      <Panel key="sent" title={t('forgottenPassword.sent.title')} titleId={`${id}-sent`}>
        <p role="status">{t('forgottenPassword.sent.text', { email: sentTo })}</p>
        <button type="button" onClick={onBack}>{t('forgottenPassword.back')}</button>
      </Panel>
    )
  }
  return (
    <Panel key="ask" title={t('forgottenPassword.ask.title')} titleId={`${id}-ask`} onSubmit={submit}>
      <p id={`${id}-what`}>{t('forgottenPassword.ask.what')}</p>
      <label>
        {t('signIn.email')}
        <input ref={field} type="email" autoComplete="username" required value={email} aria-describedby={`${id}-what`}
          onChange={(e) => onEmail(e.target.value)} />
      </label>
      {refused && (
        <p className="error" role="alert">
          {t(refused === 'off' ? 'signIn.localSignInOff' : 'forgottenPassword.ask.unavailable')}
        </p>
      )}
      <Problem error={action.error} />
      <WaitingButton type="submit" busy={action.busy}>{t('forgottenPassword.ask.submit')}</WaitingButton>
      <button type="button" className="quiet" onClick={onBack}>{t('forgottenPassword.back')}</button>
    </Panel>
  )
}

/**
 * The page a link opens: chooses the new password, which is what uses the link up. Whether the link works is
 * told only then.
 */
export function NewPasswordFromLink({ token, onChosen, onAskAgain, onBack }: {
  token: string
  /** The password is chosen, and every session of the agent ended: they sign in with it. */
  onChosen: () => void
  onAskAgain: () => void
  onBack: () => void
}) {
  const { t } = useI18n()
  const action = useAction(nobodySignedIn)
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const [invalid, setInvalid] = useState<InvalidPassword>(null)
  const [ended, setEnded] = useState(false)
  const id = useId()
  const placeKeyboard = useKeyboardPlace()
  const first = useRef<HTMLInputElement>(null)

  useEffect(() => first.current?.focus(), [])

  function submit(event: FormEvent) {
    event.preventDefault()
    const from = document.activeElement
    const problem = invalidPassword(next, repeat)
    setInvalid(problem)
    if (problem) action.clear()
    else void action.run(async () => {
      if (await choosePasswordWithLink(token, next) === 'chosen') return onChosen()
      setEnded(true)
      if (from) placeKeyboard(from, `${id}-ended`)
    })
  }

  if (ended) {
    return (
      <Panel key="ended" title={t('forgottenPassword.ended.title')} titleId={`${id}-ended`}>
        <p role="status">{t('forgottenPassword.ended.text')}</p>
        <button type="button" className="primary" onClick={onAskAgain}>{t('forgottenPassword.ended.askAgain')}</button>
        <button type="button" className="quiet" onClick={onBack}>{t('forgottenPassword.back')}</button>
      </Panel>
    )
  }
  return (
    <Panel key="choose" title={t('forgottenPassword.choose.title')} titleId={`${id}-choose`} onSubmit={submit}>
      <p id={`${id}-what`}>{t('forgottenPassword.choose.what')}</p>
      <NewPasswordFields next={next} repeat={repeat} onNext={setNext} onRepeat={setRepeat} first={first}
        why={`${id}-what`} hint={t('account.passwordRule', { count: minPasswordLength })} />
      <InvalidPasswordProblem invalid={invalid} />
      <StepProblem error={action.error} />
      <WaitingButton type="submit" busy={action.busy}>{t('forgottenPassword.choose.submit')}</WaitingButton>
      <button type="button" className="quiet" onClick={onBack}>{t('forgottenPassword.back')}</button>
    </Panel>
  )
}
