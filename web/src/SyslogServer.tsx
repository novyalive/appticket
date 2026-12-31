// The syslog server that the entries of the security record are sent to: read by who reads the record,
// set up, changed and removed by the Administrator role alone. The core sends the entries by itself:
// saving tries nothing.
import { useId, useState, type FormEvent } from 'react'
import {
  getSyslogServer, removeSyslogServer, setSyslogServer,
  type SyslogServer, type SyslogServerRequest, type SyslogSeverity,
} from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { useSession } from './session'
import { useToast } from './toastContext'
import { useAction, useLoad } from './useAction'
import { useKeyboardPlace } from './useKeyboardPlace'

/** From the most severe, as RFC 5424 orders them. */
const severities: SyslogSeverity[] = ['critical', 'error', 'warning', 'notice', 'informational']
/** The port of syslog over TLS (RFC 5425). */
const defaultPort = 6514

interface Draft {
  host: string
  port: string
  /** Whether the certificate is checked against an authority given here, and not the public ones. */
  ownAuthority: boolean
  authority: string
  lowest: SyslogSeverity
}

const draftOf = (server: SyslogServer | null): Draft => ({
  host: server?.host ?? '',
  port: String(server?.port ?? defaultPort),
  ownAuthority: Boolean(server?.certificate_authority),
  authority: server?.certificate_authority ?? '',
  lowest: server?.lowest_severity ?? 'informational',
})

export function SyslogServerCard({ onChanged, onSignedOut }: { onChanged: () => void; onSignedOut: () => void }) {
  const { t } = useI18n()
  const { agent, allCustomers } = useSession()
  const changes = agent.administrator && allCustomers
  const forwarding = useLoad(getSyslogServer, onSignedOut)
  const action = useAction(onSignedOut)
  const toast = useToast()
  const [draft, setDraft] = useState<Draft | null>(null)
  const goTo = useKeyboardPlace()
  const id = useId()
  const opener = `${id}-open`
  const server = forwarding.data?.syslog_server ?? null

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
    if (!draft || action.busy) return
    const form = event.currentTarget
    const request: SyslogServerRequest = {
      host: draft.host,
      port: Number(draft.port),
      certificate_authority: draft.ownAuthority ? draft.authority : null,
      lowest_severity: draft.lowest,
    }
    const ok = await action.run(() => setSyslogServer(request))
    await done(ok, form, t(server ? 'syslogServer.changed' : 'syslogServer.setUpDone'))
  }

  async function remove(from: Element) {
    if (action.busy || !window.confirm(t('syslogServer.confirmRemove'))) return
    await done(await action.run(removeSyslogServer), from, t('syslogServer.removed'))
  }

  const edit = (change: Partial<Draft>) => {
    action.clear()
    setDraft((draft) => draft && { ...draft, ...change })
  }
  const close = (from: Element) => {
    // What was written stays until the answer: it may be a refusal.
    if (action.busy) return
    action.clear()
    setDraft(null)
    goTo(from, opener)
  }

  return (
    <Card title={t('syslogServer.title')}>
      <Problem error={forwarding.error} />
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
              {t('syslogServer.authority')}
              <select value={draft.ownAuthority ? 'own' : 'public'}
                onChange={(e) => edit({ ownAuthority: e.target.value === 'own' })}>
                <option value="public">{t('syslogServer.publicAuthorities')}</option>
                <option value="own">{t('syslogServer.ownAuthority')}</option>
              </select>
            </label>
            {draft.ownAuthority && (
              <label>
                {t('syslogServer.certificate')}
                <textarea required rows={6} className="pem" autoComplete="off" spellCheck={false} value={draft.authority}
                  placeholder="-----BEGIN CERTIFICATE-----" aria-describedby={`${id}-certificate`}
                  onChange={(e) => edit({ authority: e.target.value })} />
              </label>
            )}
            {draft.ownAuthority && <p className="hint" id={`${id}-certificate`}>{t('syslogServer.certificateHint')}</p>}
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
              <button type="submit">{t('action.save')}</button>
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
                  <dt>{t('syslogServer.authority')}</dt>
                  <dd>
                    {server.authority_fingerprints.length === 0 ? t('syslogServer.publicAuthorities')
                      : server.authority_fingerprints.map((fingerprint) => <div key={fingerprint}>{fingerprint}</div>)}
                  </dd>
                </div>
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
                  <button type="button" className="link danger" onClick={(event) => void remove(event.currentTarget)}>
                    {t('action.remove')}
                  </button>
                )}
              </div>
            )}
          </>
        )}
      <Problem error={action.error} />
      <p className="hint">
        {t('syslogServer.hint')}
        {!changes && <> {t('syslogServer.whoChanges')}</>}
      </p>
    </Card>
  )
}
