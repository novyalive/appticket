// Two-step sign-in that is on, in the agent's account: since when, the recovery codes left, and, with a code each,
// moving to another app or phone, making new recovery codes and removing it.
import { useId, useState, type FormEvent } from 'react'
import {
  beginMoveToApp, finishMoveToApp, keepRecoveryCodes, makeRecoveryCodes, Refused, removeTwoStepSignIn,
  type NewRecoveryCodes, type TwoStepSetup, type TwoStepSignIn,
} from './api/client'
import { CodeField } from './CodeField'
import { CurrentPasswordProblem } from './CurrentPasswordProblem'
import { useI18n } from './i18n/context'
import { NoAppCodes } from './NoAppCodes'
import { useToast } from './toastContext'
import { AppToAdd, RecoveryCodes, StageTitle } from './TwoStepStages'
import { useAction } from './useAction'
import { useCodeField } from './useCodeField'
import { WaitingButton } from './WaitingButton'

type Change = 'move' | 'codes' | 'remove'

/** Where the agent is in changing it. What is left halfway is nowhere but in this page. */
type Stage =
  | { at: 'standing' }
  | { at: 'code'; change: Change }
  | { at: 'app'; setup: TwoStepSetup }
  | { at: 'recoveryCodes'; made: NewRecoveryCodes }

export function TwoStepOn({ standing, toCard, onChanged, onSignedOut }: {
  standing: TwoStepSignIn
  /** Gives the keyboard to the card, when what had it is gone. */
  toCard: () => void
  /** How it is now is to be asked again: resolves once it was. */
  onChanged: () => Promise<void>
  onSignedOut: () => void
}) {
  const { t, formatTime } = useI18n()
  const action = useAction(onSignedOut)
  const toast = useToast()
  const [stage, setStage] = useState<Stage>({ at: 'standing' })

  function toStanding() {
    setStage({ at: 'standing' })
    toCard()
  }

  /** As `action.run`, for what is over when the core says that it has ended, or that there is nothing to change. */
  async function run(change: () => Promise<void>) {
    return action.run(async () => {
      try {
        await change()
      } catch (error) {
        const code = error instanceof Refused ? error.code : null
        if (code === 'app_setup_ended' || code === 'recovery_codes_ended') toStanding()
        if (code === 'two_step_not_on') await onChanged()
        throw error
      }
    })
  }

  async function changed(message: string) {
    toast({ message })
    setStage({ at: 'standing' })
    await onChanged()
  }

  const cancel = () => {
    action.clear()
    toStanding()
  }
  // A code is refused as a current password is, but that the core says it with a code of its own.
  const error = <CurrentPasswordProblem error={action.error} />

  if (stage.at === 'code') {
    const { change } = stage
    return <CodeToChange change={change} appWorks={standing.key_works} action={action} onCancel={cancel}
      onCode={(code) => run(async () => {
        if (change === 'move') setStage({ at: 'app', setup: await beginMoveToApp(code) })
        else if (change === 'codes') setStage({ at: 'recoveryCodes', made: await makeRecoveryCodes(code) })
        else {
          await removeTwoStepSignIn(code)
          await changed(t('twoStep.removed'))
        }
      })} />
  }
  if (stage.at === 'app') {
    const { setup } = stage
    return <AppToAdd setup={setup} proves={t('twoStep.app.provesMove')} busy={action.busy} error={error} onCancel={cancel}
      onCode={(code) => run(async () => {
        await finishMoveToApp(setup.id, code)
        await changed(t('twoStep.moved'))
      })} />
  }
  if (stage.at === 'recoveryCodes') {
    const { made } = stage
    return <RecoveryCodes codes={made.recovery_codes} before={t('twoStep.codes.before')} submit={t('twoStep.useNewCodes')}
      busy={action.busy} error={error} onCancel={cancel}
      onKept={() => run(async () => {
        await keepRecoveryCodes(made.id)
        await changed(t('twoStep.newCodesInUse'))
      })} />
  }

  const { set_up_at: setUpAt, recovery_codes_left: left, key_works: appWorks, app_can_be_set_up: canMove } = standing
  const begin = (change: Change) => () => {
    action.clear()
    setStage({ at: 'code', change })
  }
  return (
    <>
      <p>{t('twoStep.on')}</p>
      <p>
        {setUpAt && t('twoStep.setUpAt', { date: formatTime(setUpAt) })}
        {left > 0 && <><br />{t('twoStep.left', { count: left })}</>}
      </p>
      {left === 0 && appWorks && <p className="warning">{t('twoStep.noneLeft')}</p>}
      {!appWorks && (canMove
        ? <p className="warning">{t(left > 0 ? 'twoStep.keyReplaced' : 'twoStep.keyReplacedNoneLeft')}</p>
        : <NoAppCodes left={left} />)}
      {error}
      {(appWorks || left > 0) && (
        <div className="two-step-changes">
          {canMove && <button type="button" onClick={begin('move')}>{t('twoStep.change.move')}</button>}
          <button type="button" onClick={begin('codes')}>{t('twoStep.change.codes')}</button>
          <button type="button" className="danger" onClick={begin('remove')}>{t('twoStep.change.remove')}</button>
        </div>
      )}
    </>
  )
}

/** Asks for the code that `change` takes, and says what the change does. */
function CodeToChange({ change, appWorks, action, onCode, onCancel }: {
  change: Change
  /** Whether the codes of the app can be checked: without it a recovery code is asked for. */
  appWorks: boolean
  action: ReturnType<typeof useAction>
  /** Resolves to whether the code was taken. */
  onCode: (code: string) => Promise<boolean>
  onCancel: () => void
}) {
  const { t } = useI18n()
  const { field, recovery, code, wrongRecovery, switchKind, typeAgain } = useCodeField(action, !appWorks)
  const id = useId()
  // Removing is done at once; the others only with a step after this one.
  const withRecovery = change === 'remove' ? 'twoStep.change.withRecovery' : 'twoStep.change.withRecoveryToBegin'
  return (
    <form className="stacked two-step" onSubmit={(event: FormEvent) => {
      event.preventDefault()
      void onCode(code).then((taken) => {
        if (!taken) typeAgain()
      })
    }}>
      <StageTitle>{t(`twoStep.change.${change}`)}</StageTitle>
      <p>{t(`twoStep.change.${change}What`)}</p>
      <CodeField {...field} describedBy={`${id}-which`} />
      <p className="hint" id={`${id}-which`}>{t(recovery ? withRecovery : 'twoStep.change.withApp')}</p>
      {appWorks && (
        <div>
          <button type="button" className="link" onClick={switchKind}>
            {t(recovery ? 'signIn.code.useApp' : 'signIn.code.useRecovery')}
          </button>
        </div>
      )}
      {wrongRecovery
        ? <p className="error" role="alert">{t('signIn.code.wrongRecovery')}</p>
        : <CurrentPasswordProblem error={action.error} />}
      <div className="move-foot">
        <button type="button" className="quiet" onClick={onCancel}>{t('twoStep.cancel')}</button>
        <WaitingButton type="submit" busy={action.busy} disabled={!code}>
          {t(change === 'remove' ? 'twoStep.change.remove' : 'twoStep.goOn')}
        </WaitingButton>
      </div>
    </form>
  )
}
