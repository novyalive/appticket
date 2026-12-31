// How long the entries of the record are kept before the core removes them, those of security and the
// others each with a time of their own: read by who reads the record, changed by the Administrator role
// alone. A shorter time first says how many entries it removes, and is sent with that number, so that the
// core refuses it when they have become more, or when the time is no longer the one this page shows.
import { useRef, useState, type FormEvent } from 'react'
import { getSecurityRecordRemoval, getSecurityRecordRetention, setSecurityRecordRetention, type EntriesKept } from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { useSession } from './session'
import { useToast } from './toastContext'
import { useAction, useLoad } from './useAction'
import { focusFirstInput } from './useKeyboardPlace'

/** The limits, in months, that the core and its database hold. */
const limits: Record<EntriesKept, { shortest: number; longest: number }> = {
  security: { shortest: 6, longest: 120 },
  others: { shortest: 1, longest: 24 },
}

export function SecurityRecordRetentionCard({ onChanged, onSignedOut }: { onChanged: () => void; onSignedOut: () => void }) {
  const { t, formatNumber } = useI18n()
  const { agent, allCustomers } = useSession()
  const changes = agent.administrator && allCustomers
  const retention = useLoad(getSecurityRecordRetention, onSignedOut)
  const parts = { changes, reload: retention.reload, onChanged, onSignedOut }

  return (
    <Card title={t('securityRecord.retention.title')}>
      <Problem error={retention.error} />
      {retention.data === null
        ? <p className="muted loading-line" role="status">{retention.error === null ? t('securityRecord.retention.loading') : ''}</p>
        : (
          <>
            <RetentionTime entries="security" now={retention.data.months} {...parts} />
            <RetentionTime entries="others" now={retention.data.other_entries_months} {...parts} />
            <p className="hint">
              {t('securityRecord.retention.hint', {
                shortest: formatNumber(limits.security.shortest), longest: formatNumber(limits.security.longest),
                othersShortest: formatNumber(limits.others.shortest), othersLongest: formatNumber(limits.others.longest),
              })}
              {!changes && <> {t('securityRecord.retention.whoChanges')}</>}
            </p>
          </>
        )}
    </Card>
  )
}

/** The retention time of the entries that share one, `now` in months: a form for who changes it. */
function RetentionTime({ entries, now, changes, reload, onChanged, onSignedOut }: {
  entries: EntriesKept
  now: number
  changes: boolean
  reload: () => Promise<unknown>
  onChanged: () => void
  onSignedOut: () => void
}) {
  const { t, rich } = useI18n()
  const monthsWords = (count: number) => t('securityRecord.retention.months', { count })
  const action = useAction(onSignedOut)
  const toast = useToast()
  // What was edited and not saved yet; null follows the time there is.
  const [draft, setDraft] = useState<string | null>(null)
  const form = useRef<HTMLFormElement>(null)

  function edit(months: string) {
    action.clear()
    // Put back to what is set, it is no longer edited.
    setDraft(months === String(now) ? null : months)
  }

  async function save(event: FormEvent) {
    event.preventDefault()
    // Not by disabling the button, which would lose the keyboard's place when the core refuses.
    if (!draft || action.busy) return
    const months = Number(draft)
    const from = document.activeElement
    let confirmed = true
    const ok = await action.run(async () => {
      let removes: number | null = null
      if (months < now) {
        removes = (await getSecurityRecordRemoval(entries, months)).removes
        confirmed = window.confirm(removes === 0
          ? t(`securityRecord.retention.confirmNone.${entries}`, { months: monthsWords(months) })
          : t(`securityRecord.retention.confirm.${entries}`, { months: monthsWords(months), count: removes }))
      }
      if (confirmed) await setSecurityRecordRetention(entries, months, removes)
    })
    if (!confirmed) return
    // Also when it was refused: the time may no longer be the one shown.
    await reload()
    if (!ok) return
    setDraft(null)
    // The button goes off: the keyboard, unless the agent has moved on, goes back to the number.
    focusFirstInput(form.current, from)
    toast({ message: t(`securityRecord.retention.saved.${entries}`) })
    onChanged()
  }

  return (
    <div>
      {changes ? (
        <form ref={form} className="setting-form" onSubmit={(event) => void save(event)}>
          <div>
            {rich(`securityRecord.retention.field.${entries}`, {
              months: (
                <input type="number" required min={limits[entries].shortest} max={limits[entries].longest} step={1} inputMode="numeric"
                  aria-label={t(`securityRecord.retention.months.${entries}`)} readOnly={action.busy}
                  value={draft ?? String(now)} onChange={(e) => edit(e.target.value)} />
              ),
            })}
          </div>
          <button type="submit" disabled={!draft} aria-label={t(`securityRecord.retention.save.${entries}`)}>{t('action.save')}</button>
        </form>
      ) : <p>{rich(`securityRecord.retention.set.${entries}`, { months: <strong>{monthsWords(now)}</strong> })}</p>}
      <Problem error={action.error} />
    </div>
  )
}
