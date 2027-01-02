// The step of a sign-in of an agent who has two-step sign-in: the password was right, and a code of their
// authenticator app, or one of their recovery codes, is asked for.
import { useEffect, useId, useRef, useState, type FormEvent } from 'react'
import { giveCode, Refused, type CodeTaken } from './api/client'
import { useI18n } from './i18n/context'
import { LanguageSwitcher } from './i18n/LanguageSwitcher'
import { NoAppCodes } from './NoAppCodes'
import { StepProblem } from './StepProblem'
import { ThemeSwitcher } from './ThemeSwitcher'
import { useAction } from './useAction'
import { WaitingButton } from './WaitingButton'

export function GiveCode({ email, onDone, onEnded, onBack }: {
  /** The address typed with the password, by which a password manager finds the code it makes. */
  email: string
  /** The code is right: resolves once the page has moved on. */
  onDone: (taken: CodeTaken) => Promise<void>
  /** The sign-in is no longer under way: it starts again. */
  onEnded: () => void
  onBack: () => void
}) {
  const { t } = useI18n()
  const action = useAction(onEnded)
  const [recovery, setRecovery] = useState(false)
  const [code, setCode] = useState('')
  const id = useId()
  const field = useRef<HTMLInputElement>(null)

  // The page before had the keyboard, and is gone; what is asked now is read out with the field.
  useEffect(() => field.current?.focus(), [recovery])

  function submit(event: FormEvent) {
    event.preventDefault()
    void action.run(async () => onDone(await giveCode(code))).then((ok) => {
      if (ok) return
      // The next one is typed in its place.
      field.current?.focus()
      field.current?.select()
    })
  }

  return (
    <form className="sign-in" aria-labelledby={`${id}-title`} onSubmit={submit}>
      <h1 id={`${id}-title`}>{t('signIn.code.title')}</h1>
      <p id={`${id}-what`}>{t(recovery ? 'signIn.code.recoveryWhat' : 'signIn.code.what')}</p>
      <label>
        {t('signIn.email')}
        <input type="email" autoComplete="username" readOnly value={email} />
      </label>
      {/* Two fields, not one that changes: a password manager and a phone's keyboard go by what each is. */}
      {recovery ? (
        <label key="recovery">
          {t('signIn.code.recovery')}
          <input ref={field} className="code-typed" type="text" autoComplete="off" autoCapitalize="characters" spellCheck={false} required
            aria-describedby={`${id}-what`} value={code} onChange={(e) => setCode(e.target.value)} />
        </label>
      ) : (
        <label key="app">
          {t('signIn.code.app')}
          <input ref={field} className="code-typed" type="text" name="one-time-code" autoComplete="one-time-code" inputMode="numeric" required
            aria-describedby={`${id}-what`} value={code} onChange={(e) => setCode(e.target.value)} />
        </label>
      )}
      {recovery && action.error instanceof Refused && action.error.code === 'wrong_code'
        ? <p className="error" role="alert">{t('signIn.code.wrongRecovery')}</p>
        : <StepProblem error={action.error} />}
      <WaitingButton type="submit" busy={action.busy}>{t('signIn.submit')}</WaitingButton>
      <button type="button" className="quiet" onClick={() => {
        setRecovery(!recovery)
        setCode('')
        action.clear()
      }}>
        {t(recovery ? 'signIn.code.useApp' : 'signIn.code.useRecovery')}
      </button>
      <button type="button" className="quiet" onClick={onBack}>{t('signIn.choose.back')}</button>
      <div className="preferences">
        <LanguageSwitcher />
        <ThemeSwitcher />
      </div>
    </form>
  )
}

/** After a sign-in with a recovery code: how many are left, and whether the app can take their place, before the desk opens. */
export function RecoveryCodeUsed({ left, keyWorks, onGoOn }: { left: number; keyWorks: boolean; onGoOn: () => void }) {
  const { t } = useI18n()
  const id = useId()
  const goOn = useRef<HTMLButtonElement>(null)
  useEffect(() => goOn.current?.focus(), [])
  return (
    <section className="sign-in" aria-labelledby={`${id}-title`}>
      <h1 id={`${id}-title`}>{t('signIn.code.usedTitle')}</h1>
      <div id={`${id}-left`}>
        {left > 0 && <p>{t('signIn.code.left', { count: left })}</p>}
        {left === 0 && keyWorks && <p>{t('signIn.code.noneLeft')}</p>}
        {!keyWorks && <NoAppCodes left={left} />}
      </div>
      <button ref={goOn} type="button" className="primary" aria-describedby={`${id}-left`} onClick={onGoOn}>{t('signIn.code.goOn')}</button>
    </section>
  )
}
