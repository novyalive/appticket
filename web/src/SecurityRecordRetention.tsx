// How long the entries of the security record are kept before the core removes them: read by who reads
// the record, changed by the Administrator role alone. A shorter time first says how many entries it
// removes, and is sent with that number, so that the core refuses it when they have become more,
// or when the time is no longer the one this page shows.
import { useRef, useState, type FormEvent } from 'react'
import { getSecurityRecordRemoval, getSecurityRecordRetention, setSecurityRecordRetention } from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { useSession } from './session'
import { useToast } from './toastContext'
import { useAction, useLoad } from './useAction'
import { focusFirstInput } from './useKeyboardPlace'

/** The limits, in months, that the core and its database hold. */
const shortest = 6
const longest = 120

export function SecurityRecordRetentionCard({ onChanged, onSignedOut }: { onChanged: () => void; onSignedOut: () => void }) {
  const { t, rich, formatNumber } = useI18n()
  const { agent, allCustomers } = useSession()
  const changes = agent.administrator && allCustomers
  const retention = useLoad(getSecurityRecordRetention, onSignedOut)
  const action = useAction(onSignedOut)
  const toast = useToast()
  // What was edited and not saved yet; null follows the time there is.
  const [draft, setDraft] = useState<string | null>(null)
  const form = useRef<HTMLFormElement>(null)
  const kept = retention.data?.months

  function edit(months: string) {
    action.clear()
    // Put back to what is set, it is no longer edited.
    setDraft(months === String(kept) ? null : months)
  }

  async function save(event: FormEvent) {
    event.preventDefault()
    // Not by disabling the button, which would lose the keyboard's place when the core refuses.
    if (kept === undefined || !draft || action.busy) return
    const months = Number(draft)
    const from = document.activeElement
    let confirmed = true
    const ok = await action.run(async () => {
      let removes: number | null = null
      if (months < kept) {
        removes = (await getSecurityRecordRemoval(months)).removes
        confirmed = window.confirm(removes === 0
          ? t('securityRecord.retention.confirmNone', { months: formatNumber(months) })
          : t('securityRecord.retention.confirm', { months: formatNumber(months), count: removes }))
      }
      if (confirmed) await setSecurityRecordRetention(months, removes)
    })
    if (!confirmed) return
    // Also when it was refused: the time may no longer be the one shown.
    await retention.reload()
    if (!ok) return
    setDraft(null)
    // The button goes off: the keyboard, unless the agent has moved on, goes back to the number.
    focusFirstInput(form.current, from)
    toast({ message: t('securityRecord.retention.saved') })
    onChanged()
  }

  return (
    <Card title={t('securityRecord.retention.title')}>
      <Problem error={retention.error} />
      {kept === undefined
        ? <p className="muted loading-line" role="status">{retention.error === null ? t('securityRecord.retention.loading') : ''}</p>
        : (
          <>
            {changes ? (
              <form ref={form} className="setting-form" onSubmit={(event) => void save(event)}>
                <div>
                  {rich('securityRecord.retention.field', {
                    months: (
                      <input type="number" required min={shortest} max={longest} step={1} inputMode="numeric"
                        aria-label={t('securityRecord.retention.months')} readOnly={action.busy}
                        value={draft ?? String(kept)} onChange={(e) => edit(e.target.value)} />
                    ),
                  })}
                </div>
                <button type="submit" disabled={!draft}>{t('action.save')}</button>
              </form>
            ) : <p>{rich('securityRecord.retention.set', { months: <strong>{formatNumber(kept)}</strong> })}</p>}
            <Problem error={action.error} />
            <p className="hint">
              {t('securityRecord.retention.hint', { shortest: formatNumber(shortest), longest: formatNumber(longest) })}
              {!changes && <> {t('securityRecord.retention.whoChanges')}</>}
            </p>
          </>
        )}
    </Card>
  )
}
