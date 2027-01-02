// The signed-in agent's own account: who they are, their role, changing their password if they have
// a local one and two-step sign-in with it, whether their work on tickets is recorded, and the switch of the single-key shortcuts.
import { useState, type FormEvent } from 'react'
import { changeOwnPassword, notFromOwnPages, Refused } from './api/client'
import { Avatar } from './Avatar'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { invalidPassword, minPasswordLength, type InvalidPassword } from './newPassword'
import { InvalidPasswordProblem, NewPasswordFields } from './NewPasswordFields'
import { PageHead } from './PageHead'
import { Problem } from './Problem'
import { useSession } from './session'
import { SingleKeysSwitch } from './SingleKeysSwitch'
import { OwnTicketWork } from './TicketWorkRecording'
import { useToast } from './toastContext'
import { TwoStepSignInCard } from './TwoStepSignIn'
import { useAction } from './useAction'

export function Account({ toShortcuts, onSignedOut }: {
  /** Whether the address leads to the switch of the single-key shortcuts. */
  toShortcuts: boolean
  onSignedOut: () => void
}) {
  const { t } = useI18n()
  const { agent } = useSession()
  return (
    <div className="page narrow">
      <PageHead title={t('account.title')} />
      <Card className="account-who">
        <Avatar name={agent.name} large />
        <dl className="label-values">
          <div><dt>{t('account.name')}</dt><dd>{agent.name}</dd></div>
          <div><dt>{t('account.email')}</dt><dd>{agent.email}</dd></div>
          <div>
            <dt>{t('account.role')}</dt>
            <dd>{agent.administrator ? t('role.administrator') : agent.role_name}</dd>
          </div>
        </dl>
      </Card>
      {agent.has_local_password
        ? (
          <>
            <ChangePassword onSignedOut={onSignedOut} />
            <TwoStepSignInCard onSignedOut={onSignedOut} />
          </>
        )
        : <p className="hint">{t('account.noLocalPassword')}</p>}
      <OwnTicketWork onSignedOut={onSignedOut} />
      <SingleKeysSwitch ledTo={toShortcuts} onSignedOut={onSignedOut} />
    </div>
  )
}

function ChangePassword({ onSignedOut }: { onSignedOut: () => void }) {
  const { t } = useI18n()
  const action = useAction(onSignedOut)
  const toast = useToast()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const [invalid, setInvalid] = useState<InvalidPassword>(null)
  const [done, setDone] = useState(false)

  function submit(event: FormEvent) {
    event.preventDefault()
    setDone(false)
    const problem = invalidPassword(next, repeat)
    setInvalid(problem)
    if (problem) {
      action.clear()
      return
    }
    void action.run(() => changeOwnPassword(current, next)).then((ok) => {
      if (!ok) return
      setCurrent('')
      setNext('')
      setRepeat('')
      setDone(true)
      toast({ message: t('account.changed') })
    })
  }

  return (
    <Card title={t('account.changePassword')}>
      <form className="stacked" onSubmit={submit}>
        <label>
          {t('account.currentPassword')}
          <input type="password" autoComplete="current-password" required value={current}
            onChange={(e) => setCurrent(e.target.value)} />
        </label>
        <NewPasswordFields next={next} repeat={repeat} onNext={setNext} onRepeat={setRepeat}
          hint={`${t('account.passwordRule', { count: minPasswordLength })} ${t('account.otherSessions')}`} />
        <InvalidPasswordProblem invalid={invalid} />
        <NotChanged error={action.error} />
        {/* The toast says it, and goes; the line stays, and is not said twice to screen readers. */}
        {done && <p className="done">{t('account.changed')}</p>}
        <div className="move-foot">
          <button type="submit" disabled={action.busy || !current || !next || !repeat}>
            {t('account.submit')}
          </button>
        </div>
      </form>
    </Card>
  )
}

/**
 * Why the core did not change the password, in the agent's language where the status says it: 403
 * for a wrong current password, unless it is the refusal of a request that does not come from the
 * help desk's own pages; 429 for too many failed sign-ins, which wrong ones count as.
 */
function NotChanged({ error }: { error: unknown }) {
  const { t } = useI18n()
  if (error instanceof Refused && error.status === 403 && !notFromOwnPages(error)) {
    return <p className="error" role="alert">{t('account.wrongCurrent')}</p>
  }
  if (error instanceof Refused && error.status === 429) {
    return (
      <p className="error" role="alert">
        {error.retryAfter === null
          ? t('signIn.tooManyFailures')
          : t('account.tooManyFailures', { count: Math.ceil(error.retryAfter / 60) })}
      </p>
    )
  }
  return <Problem error={error} />
}
