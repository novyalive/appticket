// How long the entries of the record are kept before the core removes them, those of security and the
// others each with a time of their own: read by who reads the record, changed by the Administrator role
// alone. A shorter time first says how many entries it removes, and is sent with that number, so that the
// core refuses it when they have become more, or when the time is no longer the one this page shows.
import { getSecurityRecordRemoval, getSecurityRecordRetention, setSecurityRecordRetention, type EntriesKept } from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { NumberSettingField } from './NumberSettingField'
import { Problem } from './Problem'
import { useSession } from './session'
import { useLoad } from './useAction'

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

  async function save(months: number) {
    let removes: number | null = null
    if (months < now) {
      removes = (await getSecurityRecordRemoval(entries, months)).removes
      const confirmed = window.confirm(removes === 0
        ? t(`securityRecord.retention.confirmNone.${entries}`, { months: monthsWords(months) })
        : t(`securityRecord.retention.confirm.${entries}`, { months: monthsWords(months), count: removes }))
      if (!confirmed) return false
    }
    await setSecurityRecordRetention(entries, months, removes)
    return true
  }

  return (
    <div>
      {changes ? (
        <NumberSettingField now={now} least={limits[entries].shortest} most={limits[entries].longest}
          sentence={(months) => rich(`securityRecord.retention.field.${entries}`, { months })}
          label={t(`securityRecord.retention.months.${entries}`)} saveLabel={t(`securityRecord.retention.save.${entries}`)}
          saved={t(`securityRecord.retention.saved.${entries}`)} save={save} reload={reload} onChanged={onChanged} onSignedOut={onSignedOut} />
      ) : <p>{rich(`securityRecord.retention.set.${entries}`, { months: <strong>{monthsWords(now)}</strong> })}</p>}
    </div>
  )
}
