// Two-step sign-in in the agent's account: how it is, and setting it up. Their password, the authenticator
// app and a code it shows, the recovery codes, and only then it is on, and can be changed (TwoStepOn.tsx).
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { beginTwoStepSetup, confirmTwoStepSetup, ownTwoStepSignIn, proveApp, Refused, type TwoStepSetup } from './api/client'
import { Card } from './Card'
import { CurrentPasswordProblem } from './CurrentPasswordProblem'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { useToast } from './toastContext'
import { AppToAdd, RecoveryCodes } from './TwoStepStages'
import { TwoStepOn } from './TwoStepOn'
import { useAction, useLoad } from './useAction'
import { WaitingButton } from './WaitingButton'

/** Where the agent is in setting it up. What is left halfway is nowhere but in this page. `again`: after a step, which is gone. */
type Stage =
  | { at: 'password'; again?: boolean }
  | { at: 'app'; setup: TwoStepSetup }
  | { at: 'recoveryCodes'; setup: TwoStepSetup; codes: string[] }

export function TwoStepSignInCard({ onSignedOut }: { onSignedOut: () => void }) {
  const { t } = useI18n()
  const standing = useLoad(useCallback(() => ownTwoStepSignIn(), []), onSignedOut)
  const { reload } = standing
  const card = useRef<HTMLElement>(null)
  // The steps are gone, and the keyboard with them: it goes on from the card, which says how it is now.
  const toCard = useCallback(() => card.current?.focus(), [])
  const onChanged = useCallback(async () => {
    await reload()
    toCard()
  }, [reload, toCard])
  return (
    <Card title={t('twoStep.title')} ref={card}>
      <Problem error={standing.error} />
      {standing.data && (standing.data.on
        ? <TwoStepOn standing={standing.data} toCard={toCard} onChanged={onChanged} onSignedOut={onSignedOut} />
        : <Off keyWorks={standing.data.key_works} onSetUp={onChanged} onSignedOut={onSignedOut} />)}
    </Card>
  )
}

function Off({ keyWorks, onSetUp, onSignedOut }: {
  keyWorks: boolean
  /** It is on, or was already: how it is now is to be asked again. */
  onSetUp: () => Promise<void>
  onSignedOut: () => void
}) {
  const { t } = useI18n()
  const action = useAction(onSignedOut)
  const toast = useToast()
  const [stage, setStage] = useState<Stage>({ at: 'password' })

  /** As `action.run`, for what begins again or is over when the core says that the setup has ended or is on. */
  async function run(change: () => Promise<void>) {
    await action.run(async () => {
      try {
        await change()
      } catch (error) {
        const code = error instanceof Refused ? error.code : null
        if (code === 'app_setup_ended') setStage({ at: 'password', again: true })
        if (code === 'two_step_already_on') await onSetUp()
        throw error
      }
    })
  }
  const cancel = () => {
    action.clear()
    setStage({ at: 'password', again: true })
  }
  const error = <CurrentPasswordProblem error={action.error} />

  if (stage.at === 'app') {
    const { setup } = stage
    return <AppToAdd setup={setup} proves={t('twoStep.app.proves')} busy={action.busy} error={error} onCancel={cancel}
      onCode={(code) => run(async () => setStage({ at: 'recoveryCodes', setup, codes: await proveApp(setup.id, code) }))} />
  }
  if (stage.at === 'recoveryCodes') {
    return <RecoveryCodes codes={stage.codes} submit={t('twoStep.turnOn')} busy={action.busy} error={error} onCancel={cancel}
      onKept={() => run(async () => {
        await confirmTwoStepSetup(stage.setup.id)
        toast({ message: t('twoStep.turnedOn') })
        await onSetUp()
      })} />
  }
  return (
    <>
      <p>{t('twoStep.off')}</p>
      {keyWorks
        ? <Password busy={action.busy} error={error} takesKeyboard={stage.again === true}
          onPassword={(password) => run(async () => setStage({ at: 'app', setup: await beginTwoStepSetup(password) }))} />
        : <p className="notice">{t('twoStep.keyNotWorkingOff')}</p>}
    </>
  )
}

function Password({ busy, error, takesKeyboard, onPassword }: {
  busy: boolean
  error: ReactNode
  /** Whether the keyboard goes to the field as it comes. */
  takesKeyboard: boolean
  onPassword: (password: string) => void
}) {
  const { t } = useI18n()
  const [password, setPassword] = useState('')
  const field = useRef<HTMLInputElement>(null)
  useEffect(() => { if (takesKeyboard) field.current?.focus() }, [takesKeyboard])
  return (
    <form className="stacked" onSubmit={(event) => {
      event.preventDefault()
      onPassword(password)
    }}>
      <label>
        {t('account.currentPassword')}
        <input ref={field} type="password" autoComplete="current-password" required value={password}
          onChange={(e) => setPassword(e.target.value)} />
      </label>
      {error}
      <div className="move-foot">
        <WaitingButton type="submit" busy={busy} disabled={!password}>{t('twoStep.setUp')}</WaitingButton>
      </div>
    </form>
  )
}
