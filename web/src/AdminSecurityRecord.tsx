// The security record: agents' sign-ins, the failed and refused ones, their sign-outs, and the changes
// to agents, roles and customer access and of how long it is kept, for agents whose role allows reading
// it. The most recent first, 50 at a time: Refresh starts again from the most recent. Above it, how long
// it is kept.
import { Fragment, useState } from 'react'
import { listSecurityRecord, type SecurityRecordEntry, type SecurityRecordPage } from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { LoadingOver } from './LoadingOver'
import { Problem } from './Problem'
import { SecurityRecordRetentionCard } from './SecurityRecordRetention'
import { byWhomWords, concernsWords, detailWords, kindWords } from './securityRecordWords'
import { useAction, useLoad } from './useAction'

/** How many the core gives at once (`security_record::PAGE`). */
const pageSize = 50

const loadNewest = () => listSecurityRecord(null)

/** The pages read after the newest one, `after`, and what reads the next. */
interface Older {
  after: SecurityRecordPage
  entries: SecurityRecordEntry[]
  next: string | null
}

export function AdminSecurityRecord({ onSignedOut }: { onSignedOut: () => void }) {
  const { t } = useI18n()
  const newest = useLoad(loadNewest, onSignedOut)
  const more = useAction(onSignedOut)
  const [read, setRead] = useState<Older | null>(null)
  // Those read after a newest page that a refresh replaced are left behind with it.
  const older = read?.after === newest.data ? read : null
  const entries = newest.data && [...newest.data.entries, ...(older?.entries ?? [])]
  const next = older ? older.next : newest.data?.next

  const showMore = async () => {
    const after = newest.data
    if (!after || !next) return
    await more.run(async () => {
      const page = await listSecurityRecord(next)
      setRead({ after, entries: [...(older?.entries ?? []), ...page.entries], next: page.next ?? null })
    })
  }
  const refresh = () => {
    more.clear()
    void newest.reload()
  }

  return (
    <>
      <SecurityRecordRetentionCard onChanged={refresh} onSignedOut={onSignedOut} />
      <Card title={t('securityRecord.title')} actions={(
        <button type="button" className="link" onClick={refresh}>{t('admin.refresh')}</button>
      )}>
        <p className="hint">{t('securityRecord.hint')}</p>
        <Problem error={newest.error} />
        <LoadingOver table={false}
          words={newest.data === null && newest.error === null ? t('securityRecord.loading') : ''} />
        {entries?.length === 0 && <p className="empty">{t('securityRecord.empty')}</p>}
        {entries && entries.length > 0 && (
          <div className="table-scroll">
            <table className="data security-record">
              <thead>
                <tr>
                  <th>{t('securityRecord.at')}</th><th>{t('securityRecord.what')}</th>
                  <th>{t('securityRecord.byWhom')}</th><th>{t('securityRecord.concerns')}</th>
                  <th>{t('securityRecord.address')}</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => <Row key={entry.id} entry={entry} />)}
              </tbody>
            </table>
          </div>
        )}
        <Problem error={more.error} />
        {next && (
          <button type="button" className="link" disabled={more.busy} onClick={() => void showMore()}>
            {t('securityRecord.more', { count: pageSize })}
          </button>
        )}
      </Card>
    </>
  )
}

function Row({ entry }: { entry: SecurityRecordEntry }) {
  const { t, formatTime } = useI18n()
  const refused = entry.kind === 'agent.sign_in_failed' || entry.kind === 'agent.sign_in_refused'
  return (
    <tr>
      <td><time dateTime={entry.at}>{formatTime(entry.at)}</time></td>
      <td className={refused ? 'what refused' : 'what'}>
        {kindWords(t, entry)}
        {detailWords(t, entry).map((line, n) => <Fragment key={n}> <span className="muted">{line}</span></Fragment>)}
      </td>
      <td className="name">{byWhomWords(t, entry)}</td>
      <td className="name">{concernsWords(t, entry)}</td>
      <td className="address">{entry.address ?? <span className="muted">—</span>}</td>
    </tr>
  )
}
