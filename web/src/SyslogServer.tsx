// The syslog server that the entries of the security record are sent to, and whether they arrive: read by
// who reads the record; tried, set up, changed and removed by the Administrator role alone. The core sends
// the entries by itself: saving does not try the server, which is what trying it before is for.
import { useEffect, useId, useRef, useState, type FormEvent } from 'react'
import {
  getSyslogServer, removeSyslogServer, setSyslogServer, trySyslogServer, Unauthorized,
  type RecordCategory, type SyslogFailure, type SyslogServer, type SyslogServerRequest, type SyslogSeverity,
} from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { useSession } from './session'
import { categories, categoriesWords, severities } from './securityRecordWords'
import { draftOf, isToldFirst, requestOf, usualPort, type Draft } from './syslogServerDraft'
import { useToast } from './toastContext'
import { useAction, useLoad } from './useAction'
import { useKeyboardPlace } from './useKeyboardPlace'
import { usePoll } from './usePoll'
import { WaitingButton } from './WaitingButton'

export function SyslogServerCard({ onChanged, onSignedOut }: { onChanged: () => void; onSignedOut: () => void }) {
  const { t, formatTime } = useI18n()
  const { agent, allCustomers } = useSession()
  const changes = agent.administrator && allCustomers
  const forwarding = useLoad(getSyslogServer, onSignedOut)
  usePoll(forwarding.reload)
  const removing = useAction(onSignedOut)
  const toast = useToast()
  const [changing, setChanging] = useState(false)
  const goTo = useKeyboardPlace()
  const opener = `${useId()}-open`
  const server = forwarding.data?.syslog_server ?? null
  const { not_arriving: notArriving, ended_unsent: endedUnsent = 0 } = forwarding.data ?? {}

  const close = (from: Element) => {
    setChanging(false)
    goTo(from, opener)
  }

  /** Shows what there is now, whether the change was made or refused: someone else may have changed it. */
  async function done(ok: boolean, from: Element, message: string) {
    await forwarding.reload()
    if (!ok) return
    close(from)
    toast({ message })
    onChanged()
  }

  async function remove(from: Element) {
    if (removing.busy || !window.confirm(t('syslogServer.confirmRemove'))) return
    await done(await removing.run(removeSyslogServer), from, t('syslogServer.removed'))
  }

  return (
    <Card title={t('syslogServer.title')}>
      <Problem error={forwarding.error} />
      {notArriving && (
        <div className="warning" role="note">
          <p>
            {t(notArriving.reason ? 'syslogServer.notArriving' : 'syslogServer.stillWaiting',
              { since: formatTime(notArriving.since), count: notArriving.waiting })}
          </p>
          {notArriving.reason && <p>{t(`syslogServer.reason.${notArriving.reason}`)}</p>}
        </div>
      )}
      {endedUnsent > 0 && <p className="notice">{t('syslogServer.endedUnsent', { count: endedUnsent })}</p>}
      {forwarding.data === null
        ? <p className="muted loading-line" role="status">{forwarding.error === null ? t('syslogServer.loading') : ''}</p>
        : changing ? (
          <SyslogServerForm server={server} onClose={close} onSignedOut={onSignedOut}
            onAnswered={(ok, from) => done(ok, from, t(server ? 'syslogServer.changed' : 'syslogServer.setUpDone'))} />
        ) : (
          <>
            {server ? (
              <dl className="label-values syslog-server">
                <div>
                  <dt>{t('syslogServer.host')}</dt>
                  <dd>{server.host}</dd>
                </div>
                <div>
                  <dt>{t('syslogServer.port')}</dt>
                  <dd>{server.port}</dd>
                </div>
                <div>
                  <dt>{t('syslogServer.connection')}</dt>
                  <dd>{t(server.encrypted ? 'syslogServer.encrypted' : 'syslogServer.unencrypted')}</dd>
                </div>
                {server.encrypted && (
                  <div>
                    <dt>{t('syslogServer.authority')}</dt>
                    <dd>
                      {server.authority_fingerprints.length === 0 ? t('syslogServer.publicAuthorities')
                        : server.authority_fingerprints.map((fingerprint) => <div key={fingerprint}>{fingerprint}</div>)}
                    </dd>
                  </div>
                )}
                <div>
                  <dt>{t('syslogServer.lowest')}</dt>
                  <dd>{t(`syslogServer.severity.${server.lowest_severity}`)}</dd>
                </div>
                <div>
                  <dt>{t('syslogServer.categories')}</dt>
                  <dd>{categoriesWords(t, server.categories)}</dd>
                </div>
              </dl>
            ) : <p>{t('syslogServer.none')}</p>}
            {changes && (
              <div className="cell-actions">
                <button type="button" className="link" id={opener} onClick={() => { removing.clear(); setChanging(true) }}>
                  {t(server ? 'syslogServer.change' : 'syslogServer.setUp')}
                </button>
                {server && (
                  <WaitingButton className="link danger" busy={removing.busy} onClick={(event) => void remove(event.currentTarget)}>
                    {t('action.remove')}
                  </WaitingButton>
                )}
              </div>
            )}
            <Said text={removing.busy ? t('syslogServer.telling') : ''} />
            <Problem error={removing.error} />
          </>
        )}
      <p className="hint">
        {t('syslogServer.hint')}
        {!changes && <> {t('syslogServer.whoChanges')}</>}
      </p>
    </Card>
  )
}

/** What the core is doing or has done. There also while it is empty, and out of the way then, so that what it
 *  comes to say is read out. */
function Said({ text }: { text: string }) {
  return <p className={text ? undefined : 'visually-hidden'} role="status">{text}</p>
}

/** How trying what a form says goes: under way, answered with why the server did not take it, if so, or failed. */
type Try = 'under way' | { reason: SyslogFailure | null } | { error: unknown }

/** Tries a server for as long as nobody leaves it: an answer that comes after says nothing. */
function useTry(onSignedOut: () => void) {
  const [state, setState] = useState<Try | null>(null)
  const underWay = useRef<AbortController | null>(null)
  // Leaving the page leaves the try too.
  useEffect(() => () => underWay.current?.abort(), [])

  const leave = () => {
    underWay.current?.abort()
    underWay.current = null
    setState(null)
  }
  const run = async (server: SyslogServerRequest) => {
    leave()
    const mine = new AbortController()
    underWay.current = mine
    setState('under way')
    let answer: Try
    try {
      answer = { reason: await trySyslogServer(server, mine.signal) }
    } catch (error) {
      if (error instanceof Unauthorized && underWay.current === mine) onSignedOut()
      answer = { error }
    }
    if (underWay.current === mine) setState(answer)
  }
  return { state, run, leave }
}

/** Sets up a syslog server, or changes `server`. `onAnswered` is told whether the core made the change. */
function SyslogServerForm({ server, onAnswered, onClose, onSignedOut }: {
  server: SyslogServer | null
  onAnswered: (ok: boolean, from: Element) => Promise<void>
  onClose: (from: Element) => void
  onSignedOut: () => void
}) {
  const { t } = useI18n()
  const [draft, setDraft] = useState(() => draftOf(server))
  const saving = useAction(onSignedOut)
  /** Whether the server there was when it was saved is told of the change first. */
  const [telling, setTelling] = useState(false)
  const trying = useTry(onSignedOut)
  const id = useId()
  const busy = saving.busy || trying.state === 'under way'

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const form = event.currentTarget
    const asked = requestOf(draft)
    trying.leave()
    setTelling(server !== null && isToldFirst(server, asked))
    await onAnswered(await saving.run(() => setSyslogServer(asked)), form)
  }

  async function tryIt(form: HTMLFormElement | null) {
    if (busy || !form?.reportValidity()) return
    saving.clear()
    await trying.run(requestOf(draft))
  }

  const edit = (change: Partial<Draft>) => {
    saving.clear()
    trying.leave()
    setDraft((draft) => ({ ...draft, ...change }))
  }
  const choose = (category: RecordCategory, sent: boolean) => edit({
    categories: categories.filter((other) => (other === category ? sent : draft.categories.includes(other))),
  })
  const close = (from: Element) => {
    // What was written stays until the answer: it may be a refusal.
    if (saving.busy) return
    trying.leave()
    onClose(from)
  }

  const answer = trying.state === 'under way' ? null : trying.state
  const reason = answer && 'reason' in answer ? answer.reason : undefined
  const said = trying.state === 'under way' ? t('syslogServer.trying')
    : saving.busy && telling ? t('syslogServer.telling')
      : reason === null ? t('syslogServer.taken') : ''
  const ownAuthority = draft.encrypted && draft.ownAuthority
  const encrypt = (encrypted: boolean) => {
    // The usual port goes with the connection; another one was chosen.
    const usual = draft.port === String(usualPort(!encrypted))
    edit({ encrypted, acknowledged: false, ...(usual && { port: String(usualPort(encrypted)) }) })
  }

  return (
    <form className="stacked syslog-server" onSubmit={(event) => void save(event)}
      onKeyDown={(event) => { if (event.key === 'Escape') close(event.currentTarget) }}>
      <label>
        {t('syslogServer.host')}
        <input required autoFocus autoComplete="off" spellCheck={false} maxLength={253} value={draft.host}
          placeholder="logs.example.com" onChange={(e) => edit({ host: e.target.value })} />
      </label>
      <label className="port">
        {t('syslogServer.port')}
        <input type="number" required min={1} max={65535} step={1} inputMode="numeric" value={draft.port}
          onChange={(e) => edit({ port: e.target.value })} />
      </label>
      <label>
        {t('syslogServer.connection')}
        <select value={draft.encrypted ? 'tls' : 'tcp'} onChange={(e) => encrypt(e.target.value === 'tls')}>
          <option value="tls">{t('syslogServer.encrypted')}</option>
          <option value="tcp">{t('syslogServer.unencrypted')}</option>
        </select>
      </label>
      {!draft.encrypted && (
        <div className="warning" role="note">
          <p id={`${id}-unencrypted`}>{t('syslogServer.unencryptedWarning')}</p>
          <label className="acknowledge">
            <input type="checkbox" required checked={draft.acknowledged} aria-describedby={`${id}-unencrypted`}
              onChange={(e) => edit({ acknowledged: e.target.checked })} />
            {t('syslogServer.acknowledge')}
          </label>
        </div>
      )}
      {draft.encrypted && (
        <label>
          {t('syslogServer.authority')}
          <select value={draft.ownAuthority ? 'own' : 'public'}
            onChange={(e) => edit({ ownAuthority: e.target.value === 'own' })}>
            <option value="public">{t('syslogServer.publicAuthorities')}</option>
            <option value="own">{t('syslogServer.ownAuthority')}</option>
          </select>
        </label>
      )}
      {ownAuthority && (
        <label>
          {t('syslogServer.certificate')}
          <textarea required rows={6} className="pem" autoComplete="off" spellCheck={false} value={draft.authority}
            placeholder="-----BEGIN CERTIFICATE-----" aria-describedby={`${id}-certificate`}
            onChange={(e) => edit({ authority: e.target.value })} />
        </label>
      )}
      {ownAuthority && <p className="hint" id={`${id}-certificate`}>{t('syslogServer.certificateHint')}</p>}
      <label>
        {t('syslogServer.lowest')}
        <select value={draft.lowest} aria-describedby={`${id}-lowest`}
          onChange={(e) => edit({ lowest: e.target.value as SyslogSeverity })}>
          {severities.map((severity) => (
            <option key={severity} value={severity}>{t(`syslogServer.severity.${severity}`)}</option>
          ))}
        </select>
      </label>
      <p className="hint" id={`${id}-lowest`}>{t('syslogServer.lowestHint')}</p>
      <fieldset aria-describedby={`${id}-categories`}>
        <legend>{t('syslogServer.categories')}</legend>
        {categories.map((category, n) => (
          <label key={category}>
            {/* The first says what is wrong when none is chosen: the form is then neither saved nor tried. */}
            <input type="checkbox" checked={draft.categories.includes(category)}
              ref={(box) => { if (n === 0) box?.setCustomValidity(draft.categories.length ? '' : t('syslogServer.noCategory')) }}
              onChange={(e) => choose(category, e.target.checked)} />
            {t(`securityRecord.category.${category}`)}
          </label>
        ))}
      </fieldset>
      <p className="hint" id={`${id}-categories`}>{t('syslogServer.categoriesHint')}</p>
      <div className="row">
        <WaitingButton type="submit" busy={busy}>{t('action.save')}</WaitingButton>
        <WaitingButton busy={busy} onClick={(event) => void tryIt(event.currentTarget.form)}>{t('syslogServer.try')}</WaitingButton>
        <WaitingButton className="quiet" busy={saving.busy} onClick={(event) => close(event.currentTarget)}>
          {t('action.cancel')}
        </WaitingButton>
      </div>
      <Said text={said} />
      {reason && (
        <p className="error" role="alert">
          {t('syslogServer.notTaken', { reason: t(`syslogServer.reason.${reason}`) })}
        </p>
      )}
      <Problem error={(answer && 'error' in answer ? answer.error : null) ?? saving.error} />
    </form>
  )
}
