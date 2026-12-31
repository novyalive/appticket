// The syslog server that the entries of the security record are sent to, and whether they arrive: read by
// who reads the record; tried, set up, changed and removed by the Administrator role alone. The core sends
// the entries by itself: saving does not try the server, which is what trying it before is for.
import { useId, useState, type FormEvent } from 'react'
import {
  getSyslogServer, removeSyslogServer, setSyslogServer, trySyslogServer,
  type SyslogFailure, type SyslogServer, type SyslogServerRequest, type SyslogSeverity,
} from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { useSession } from './session'
import { useToast } from './toastContext'
import { useAction, useLoad } from './useAction'
import { useKeyboardPlace } from './useKeyboardPlace'
import { usePoll } from './usePoll'
import { WaitingButton } from './WaitingButton'

/** From the most severe, as RFC 5424 orders them. */
const severities: SyslogSeverity[] = ['critical', 'error', 'warning', 'notice', 'informational']
/** The port of syslog over TLS (RFC 5425), and the one it has by custom without encryption. */
const usualPort = (encrypted: boolean) => (encrypted ? 6514 : 514)

interface Draft {
  host: string
  port: string
  encrypted: boolean
  /** Without encryption: that whoever sets the server up knows what that means. Asked each time. */
  acknowledged: boolean
  /** Whether the certificate is checked against an authority given here, and not the public ones. */
  ownAuthority: boolean
  authority: string
  lowest: SyslogSeverity
}

const draftOf = (server: SyslogServer | null): Draft => ({
  host: server?.host ?? '',
  port: String(server?.port ?? usualPort(true)),
  encrypted: server?.encrypted ?? true,
  acknowledged: false,
  ownAuthority: Boolean(server?.certificate_authority),
  authority: server?.certificate_authority ?? '',
  lowest: server?.lowest_severity ?? 'informational',
})

const requestOf = (draft: Draft): SyslogServerRequest => ({
  host: draft.host,
  port: Number(draft.port),
  encrypted: draft.encrypted,
  unencrypted_acknowledged: !draft.encrypted && draft.acknowledged,
  certificate_authority: draft.encrypted && draft.ownAuthority ? draft.authority : null,
  lowest_severity: draft.lowest,
})

export function SyslogServerCard({ onChanged, onSignedOut }: { onChanged: () => void; onSignedOut: () => void }) {
  const { t, formatTime } = useI18n()
  const { agent, allCustomers } = useSession()
  const changes = agent.administrator && allCustomers
  const forwarding = useLoad(getSyslogServer, onSignedOut)
  usePoll(forwarding.reload)
  const action = useAction(onSignedOut)
  const trying = useAction(onSignedOut)
  /** What came of trying what the form says now; null before. */
  const [tried, setTried] = useState<{ reason: SyslogFailure | null } | null>(null)
  const toast = useToast()
  const [draft, setDraft] = useState<Draft | null>(null)
  const goTo = useKeyboardPlace()
  const id = useId()
  const opener = `${id}-open`
  const server = forwarding.data?.syslog_server ?? null
  const { not_arriving: notArriving, ended_unsent: endedUnsent = 0 } = forwarding.data ?? {}
  const busy = action.busy || trying.busy

  /** Shows what there is now, whether the change was made or refused: someone else may have changed it. */
  async function done(ok: boolean, from: Element, message: string) {
    await forwarding.reload()
    if (!ok) return
    setDraft(null)
    goTo(from, opener)
    toast({ message })
    onChanged()
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!draft || busy) return
    const form = event.currentTarget
    forgetTrying()
    const ok = await action.run(() => setSyslogServer(requestOf(draft)))
    await done(ok, form, t(server ? 'syslogServer.changed' : 'syslogServer.setUpDone'))
  }

  async function tryIt(form: HTMLFormElement | null) {
    if (!draft || busy || !form?.reportValidity()) return
    action.clear()
    forgetTrying()
    await trying.run(async () => setTried({ reason: await trySyslogServer(requestOf(draft)) }))
  }

  async function remove(from: Element) {
    if (action.busy || !window.confirm(t('syslogServer.confirmRemove'))) return
    await done(await action.run(removeSyslogServer), from, t('syslogServer.removed'))
  }

  const forgetTrying = () => {
    trying.clear()
    setTried(null)
  }
  const edit = (change: Partial<Draft>) => {
    action.clear()
    forgetTrying()
    setDraft((draft) => draft && { ...draft, ...change })
  }
  const close = (from: Element) => {
    // What was written stays until the answer: it may be a refusal.
    if (busy) return
    action.clear()
    forgetTrying()
    setDraft(null)
    goTo(from, opener)
  }

  const said = trying.busy ? t('syslogServer.trying')
    : action.busy && server ? t('syslogServer.telling')
      : tried?.reason === null ? t('syslogServer.taken') : ''
  const ownAuthority = draft?.encrypted && draft.ownAuthority
  const encrypt = (encrypted: boolean) => {
    // The usual port goes with the connection; another one was chosen.
    const usual = draft?.port === String(usualPort(!encrypted))
    edit({ encrypted, acknowledged: false, ...(usual && { port: String(usualPort(encrypted)) }) })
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
        : draft ? (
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
            <div className="row">
              <WaitingButton type="submit" busy={busy}>{t('action.save')}</WaitingButton>
              <WaitingButton busy={busy} onClick={(event) => void tryIt(event.currentTarget.form)}>{t('syslogServer.try')}</WaitingButton>
              <button type="button" className="quiet" onClick={(event) => close(event.currentTarget)}>{t('action.cancel')}</button>
            </div>
          </form>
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
              </dl>
            ) : <p>{t('syslogServer.none')}</p>}
            {changes && (
              <div className="cell-actions">
                <button type="button" className="link" id={opener} onClick={() => { action.clear(); setDraft(draftOf(server)) }}>
                  {t(server ? 'syslogServer.change' : 'syslogServer.setUp')}
                </button>
                {server && (
                  <WaitingButton className="link danger" busy={busy} onClick={(event) => void remove(event.currentTarget)}>
                    {t('action.remove')}
                  </WaitingButton>
                )}
              </div>
            )}
          </>
        )}
      {/* There also while it is empty, and out of the way then, so that what it comes to say is read out. */}
      <p className={said ? undefined : 'visually-hidden'} role="status">{said}</p>
      {tried?.reason && (
        <p className="error" role="alert">
          {t('syslogServer.notTaken', { reason: t(`syslogServer.reason.${tried.reason}`) })}
        </p>
      )}
      <Problem error={trying.error ?? action.error} />
      <p className="hint">
        {t('syslogServer.hint')}
        {!changes && <> {t('syslogServer.whoChanges')}</>}
      </p>
    </Card>
  )
}
