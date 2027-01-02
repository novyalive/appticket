// The stages that setting up two-step sign-in shares with changing it: the app to add, and the recovery codes to keep.
import { useEffect, useId, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import type { TwoStepSetup } from './api/client'
import { download } from './download'
import { useI18n } from './i18n/context'
import { QrCode } from './QrCode'
import { qrCode } from './qrModules'
import { recoveryCodesText } from './recoveryCodes'
import { useSession } from './session'
import { WaitingButton } from './WaitingButton'

/** The heading of a stage, which takes the keyboard as the stage comes: the one before, with it, is gone. */
export function StageTitle({ children }: { children: ReactNode }) {
  const title = useRef<HTMLHeadingElement>(null)
  useEffect(() => title.current?.focus(), [])
  return <h3 ref={title} tabIndex={-1}>{children}</h3>
}

export function AppToAdd({ setup, proves, busy, error, onCode, onCancel }: {
  setup: TwoStepSetup
  /** What the code of the app is for. */
  proves: string
  busy: boolean
  error: ReactNode
  onCode: (code: string) => void
  onCancel: () => void
}) {
  const { t } = useI18n()
  const [code, setCode] = useState('')
  const id = useId()
  const picture = useMemo(() => qrCode(setup.address), [setup.address])
  return (
    <form className="stacked two-step" onSubmit={(event: FormEvent) => {
      event.preventDefault()
      onCode(code)
    }}>
      <StageTitle>{t('twoStep.app.title')}</StageTitle>
      {picture && <p>{t('twoStep.app.scan')}</p>}
      <div className="two-step-app">
        {picture && <QrCode code={picture} label={t('twoStep.app.qrCode')} />}
        <div>
          <p id={`${id}-key`}>{t(picture ? 'twoStep.app.byHand' : 'twoStep.app.noPicture')}</p>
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
      <p className="hint" id={`${id}-proves`}>{proves}</p>
      {error}
      <div className="move-foot">
        <button type="button" className="quiet" onClick={onCancel}>{t('twoStep.cancel')}</button>
        <WaitingButton type="submit" busy={busy} disabled={!code}>{t('twoStep.goOn')}</WaitingButton>
      </div>
    </form>
  )
}

export function RecoveryCodes({ codes, before, submit, busy, error, onKept, onCancel }: {
  codes: string[]
  /** What becomes of the ones the agent had, if any. */
  before?: string
  /** What the button that says that they are kept does. */
  submit: string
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
      {before && <p>{before}</p>}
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
        <WaitingButton type="submit" busy={busy} disabled={!kept}>{submit}</WaitingButton>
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
