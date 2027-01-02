// Two-step sign-in in the agent's account: how it is, and setting it up. Their password, the authenticator
// app and a code it shows, the recovery codes, and only then it is on.
import { useCallback, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import {
  beginTwoStepSetup, confirmTwoStepSetup, notFromOwnPages, ownTwoStepSignIn, proveApp, Refused, type TwoStepSetup, type TwoStepSignIn,
} from './api/client'
import { Card } from './Card'
import { download } from './download'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { QrCode } from './QrCode'
import { recoveryCodesText } from './recoveryCodes'
import { useSession } from './session'
import { useToast } from './toastContext'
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
  const onSetUp = useCallback(async () => {
    await reload()
    card.current?.focus()
  }, [reload])
  return (
    <Card title={t('twoStep.title')} ref={card}>
      <Problem error={standing.error} />
      {standing.data && (standing.data.on
        ? <On standing={standing.data} />
        : <Off keyWorks={standing.data.key_works} onSetUp={onSetUp} onSignedOut={onSignedOut} />)}
    </Card>
  )
}

function On({ standing }: { standing: TwoStepSignIn }) {
  const { t } = useI18n()
  return (
    <>
      <p>{t('twoStep.on')}</p>
      {standing.recovery_codes_left === 0
        ? <p className="warning">{t('twoStep.noneLeft')}</p>
        : <p>{t('twoStep.left', { count: standing.recovery_codes_left })}</p>}
      {!standing.key_works && <p className="warning">{t('twoStep.keyNotWorkingOn')}</p>}
    </>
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
  const error = <NotSetUp error={action.error} />

  if (stage.at === 'app') {
    const { setup } = stage
    return <App setup={setup} busy={action.busy} error={error} onCancel={cancel}
      onCode={(code) => run(async () => setStage({ at: 'recoveryCodes', setup, codes: await proveApp(setup.id, code) }))} />
  }
  if (stage.at === 'recoveryCodes') {
    return <RecoveryCodes codes={stage.codes} busy={action.busy} error={error} onCancel={cancel}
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

/** The heading of a stage, which takes the keyboard as the stage comes: the one before, with it, is gone. */
function StageTitle({ children }: { children: ReactNode }) {
  const title = useRef<HTMLHeadingElement>(null)
  useEffect(() => title.current?.focus(), [])
  return <h3 ref={title} tabIndex={-1}>{children}</h3>
}

function App({ setup, busy, error, onCode, onCancel }: {
  setup: TwoStepSetup
  busy: boolean
  error: ReactNode
  onCode: (code: string) => void
  onCancel: () => void
}) {
  const { t } = useI18n()
  const [code, setCode] = useState('')
  const id = useId()
  return (
    <form className="stacked two-step" onSubmit={(event: FormEvent) => {
      event.preventDefault()
      onCode(code)
    }}>
      <StageTitle>{t('twoStep.app.title')}</StageTitle>
      <p>{t('twoStep.app.scan')}</p>
      <div className="two-step-app">
        <QrCode text={setup.address} label={t('twoStep.app.qrCode')} />
        <div>
          <p id={`${id}-key`}>{t('twoStep.app.byHand')}</p>
          {/* In groups to read, which whoever copies it does not get. */}
          <code aria-describedby={`${id}-key`}>
            {(setup.key.match(/.{1,4}/g) ?? []).map((letters, at) => <span key={at}>{letters}</span>)}
          </code>
          <p className="hint">{t('twoStep.app.byHandKind')}</p>
        </div>
      </div>
      <label>
        {t('twoStep.app.code')}
        <input className="code-typed" type="text" name="one-time-code" autoComplete="one-time-code" inputMode="numeric" required
          aria-describedby={`${id}-proves`} value={code} onChange={(e) => setCode(e.target.value)} />
      </label>
      <p className="hint" id={`${id}-proves`}>{t('twoStep.app.proves')}</p>
      {error}
      <div className="move-foot">
        <button type="button" className="quiet" onClick={onCancel}>{t('twoStep.cancel')}</button>
        <WaitingButton type="submit" busy={busy} disabled={!code}>{t('twoStep.goOn')}</WaitingButton>
      </div>
    </form>
  )
}

function RecoveryCodes({ codes, busy, error, onKept, onCancel }: {
  codes: string[]
  busy: boolean
  error: ReactNode
  onKept: () => void
  onCancel: () => void
}) {
  const { t } = useI18n()
  const { agent } = useSession()
  const [kept, setKept] = useState(false)
  const [copied, setCopied] = useState<boolean | null>(null)
  const [whose, each] = [t('twoStep.codes.of', { email: agent.email }), t('twoStep.codes.each')]

  function copy() {
    // The clipboard is there only on a secure origin; the codes can still be selected by hand.
    if (!navigator.clipboard) setCopied(false)
    else navigator.clipboard.writeText(codes.join('\n')).then(() => setCopied(true), () => setCopied(false))
  }

  return (
    <form className="stacked two-step" onSubmit={(event) => {
      event.preventDefault()
      onKept()
    }}>
      <StageTitle>{t('twoStep.codes.title')}</StageTitle>
      <p>{t('twoStep.codes.what')}</p>
      <ul className="recovery-codes">{codes.map((code) => <li key={code}><code>{code}</code></li>)}</ul>
      <div className="row">
        <button type="button" onClick={copy}>{t('twoStep.codes.copy')}</button>
        <button type="button" onClick={() => window.print()}>{t('twoStep.codes.print')}</button>
        <button type="button" onClick={() =>
          download('recovery-codes.txt', new Blob([recoveryCodesText([whose, each], codes)], { type: 'text/plain;charset=utf-8' }))}>
          {t('twoStep.codes.save')}
        </button>
      </div>
      <p className="hint" role="status">{copied === null ? '' : t(copied ? 'twoStep.codes.copied' : 'twoStep.codes.notCopied')}</p>
      <p className="warning">{t('twoStep.codes.once')}</p>
      <label className="acknowledge">
        <input type="checkbox" required checked={kept} onChange={(e) => setKept(e.target.checked)} />
        {t('twoStep.codes.kept')}
      </label>
      <p className="hint">{t('twoStep.codes.otherSessions')}</p>
      {error}
      <div className="move-foot">
        <button type="button" className="quiet" onClick={onCancel}>{t('twoStep.cancel')}</button>
        <WaitingButton type="submit" busy={busy} disabled={!kept}>{t('twoStep.turnOn')}</WaitingButton>
      </div>
      {/* What the browser prints in place of the page (.codes-paper in index.css). */}
      {createPortal(
        <div className="codes-paper">
          <h1>{whose}</h1>
          <p>{each}</p>
          <ul>{codes.map((code) => <li key={code}><code>{code}</code></li>)}</ul>
        </div>,
        document.body,
      )}
    </form>
  )
}

/** Why the core did not go on, in the agent's language: a wrong password (403), or too many failed sign-ins (429). */
function NotSetUp({ error }: { error: unknown }) {
  const { t } = useI18n()
  if (error instanceof Refused && error.status === 403 && error.code === null && !notFromOwnPages(error)) {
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
