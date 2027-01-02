// The activity record, each entry with its category and severity: of security, agents' sign-ins, the failed and
// refused ones, their sign-outs, the changes to agents, roles and customer access, of how long it is kept and
// of where it is sent, and the exports; of configuration, the changes to the installation's settings and to
// customers, requesters, sites, assets and services; of tickets, the work on them while it is recorded; of
// operation, how the product runs. For agents whose role allows reading it. The most recent first, 50 at a
// time: Refresh starts again from the most recent. The address keeps what it is filtered by, and Export gives
// every entry of the filters.
// Above it, how long it is kept, whether the work on tickets is in it and the syslog server it is sent to.
import { Fragment, useCallback, useState } from 'react'
import {
  listSecurityRecord, securityRecordChoices, securityRecordExport,
  type SecurityRecordChoices, type SecurityRecordEntry, type SecurityRecordPage,
} from './api/client'
import { Card } from './Card'
import { CompactSelect } from './CompactSelect'
import { download } from './download'
import { useI18n } from './i18n/context'
import { LoadingOver } from './LoadingOver'
import { operationWords } from './operationWords'
import { PeriodDays } from './PeriodDays'
import { Problem } from './Problem'
import {
  go, isId, noSecurityRecordFilters, replace, securityRecordHref, securityRecordQuery, useRoute, type SecurityRecordFilters,
} from './route'
import { SecurityRecordRetentionCard } from './SecurityRecordRetention'
import { changeWords, concernedNowWords } from './recordedChangeWords'
import { settingWords } from './recordedSettingWords'
import {
  byWhom, byWhomWords, categories, concerned, concernsWords, detailWords, exportWords, kindNamed, kindWords, securityRecordKinds,
  severities, tokenEndWords,
} from './securityRecordWords'
import { daysProblem } from './statisticsWords'
import { SyslogServerCard } from './SyslogServer'
import { TicketWorkRecordingCard } from './TicketWorkRecording'
import { ticketWorkWords } from './ticketWorkWords'
import { useAction, useLoad } from './useAction'
import { useExport } from './useExport'
import { WaitingButton } from './WaitingButton'

/** How many the core gives at once (`security_record::PAGE`). */
const pageSize = 50

/** The pages read after the newest one, `after`, and what reads the next. */
interface Older {
  after: SecurityRecordPage
  entries: SecurityRecordEntry[]
  next: string | null
}

export function AdminSecurityRecord({ onSignedOut }: { onSignedOut: () => void }) {
  const { t, locale, errorText } = useI18n()
  const route = useRoute()
  const filters = (route.view === 'admin' && route.filters) || noSecurityRecordFilters
  // Two days in the address that make no period are not asked: the fields say what is wrong.
  const cannotAsk = daysProblem(filters) !== null
  const load = useCallback(
    async () => (cannotAsk ? null : listSecurityRecord(securityRecordQuery(filters), null)),
    [cannotAsk, filters])
  const newest = useLoad(load, onSignedOut)
  const more = useAction(onSignedOut)
  const [read, setRead] = useState<Older | null>(null)
  // While the entries of other filters load, the last ones stay, dimmed and under words that say what
  // they are, so that the page does not jump; not when they fail to load.
  const [last, setLast] = useState<SecurityRecordPage | null>(null)
  if (newest.data && newest.data !== last) setLast(newest.data)
  const loading = !cannotAsk && newest.data === null && newest.error === null
  const shown = newest.data ?? (loading ? last : null)
  // Those read after a newest page that a refresh replaced are left behind with it.
  const older = read?.after === shown ? read : null
  const entries = shown && [...shown.entries, ...(older?.entries ?? [])]
  const next = older ? older.next : shown?.next
  const narrowed = Object.values(filters).some(Boolean)

  const showMore = async () => {
    const after = newest.data
    if (!after || !next) return
    await more.run(async () => {
      const page = await listSecurityRecord(securityRecordQuery(filters), next)
      setRead({ after, entries: [...(older?.entries ?? []), ...page.entries], next: page.next ?? null })
    })
  }
  const refresh = () => {
    more.clear()
    void newest.reload()
  }
  const exporting = useExport(JSON.stringify(filters), onSignedOut)
  const exportFile = () => void exporting.run(async () => {
    const file = await securityRecordExport(securityRecordQuery(filters), locale)
    download(file.name, file.content)
  })

  return (
    <>
      <SecurityRecordRetentionCard onChanged={refresh} onSignedOut={onSignedOut} />
      <TicketWorkRecordingCard onChanged={refresh} onSignedOut={onSignedOut} />
      <SyslogServerCard onChanged={refresh} onSignedOut={onSignedOut} />
      <Card title={t('securityRecord.title')} className="security-record-card" actions={(
        <>
          <WaitingButton className="link" busy={exporting.busy} disabled={cannotAsk} onClick={exportFile}>{t('statistics.exportCsv')}</WaitingButton>
          <button type="button" className="link" onClick={refresh}>{t('admin.refresh')}</button>
        </>
      )}>
        <p className="hint">{t('securityRecord.hint')}</p>
        <p className="visually-hidden" role="status">{exporting.busy ? t('statistics.exporting') : ''}</p>
        {exporting.error !== null && (
          <p className="error" role="alert">{t('statistics.exportFailed', { reason: errorText(exporting.error) })}</p>
        )}
        <Filters filters={filters} narrowed={narrowed} onSignedOut={onSignedOut} />
        <Problem error={newest.error} />
        <LoadingOver table={Boolean(entries?.length)}
          words={!loading ? '' : t(entries?.length ? 'securityRecord.loadingOthers' : 'securityRecord.loading')} />
        {newest.data?.entries.length === 0 && (
          <p className="empty">{narrowed ? t('securityRecord.noMatch', { reset: t('filters.reset') }) : t('securityRecord.empty')}</p>
        )}
        {entries && entries.length > 0 && (
          <div className="table-scroll" aria-busy={loading}>
            <table className="data security-record">
              <thead>
                <tr>
                  <th>{t('securityRecord.at')}</th><th>{t('securityRecord.categoryAndSeverity')}</th>
                  <th>{t('securityRecord.what')}</th>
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
        {next && !loading && (
          <button type="button" className="link" disabled={more.busy} onClick={() => void showMore()}>
            {t('securityRecord.more', { count: pageSize })}
          </button>
        )}
      </Card>
    </>
  )
}

/** What the record is filtered by, each a choice that the address keeps. */
function Filters({ filters, narrowed, onSignedOut }: {
  filters: SecurityRecordFilters
  narrowed: boolean
  onSignedOut: () => void
}) {
  const { t } = useI18n()
  const { data: choices, error } = useLoad<SecurityRecordChoices>(securityRecordChoices, onSignedOut)
  const href = (change: Partial<SecurityRecordFilters>) => securityRecordHref({ ...filters, ...change })
  const agents = (deactivated: boolean) => choices?.agents.filter((agent) => agent.deactivated === deactivated)
  const roles = (removed: boolean) => choices?.roles.filter((role) => role.removed === removed)
  const allAgents = (
    <>
      <Named label={t('admin.agents')} list={agents(false)} />
      <Named label={t('filters.deactivatedAgents')} list={agents(true)} />
    </>
  )
  /** An id of the address that is nobody's: it can still be taken off. */
  const unknown = (chosen: string, known: { id: string }[]) =>
    choices && isId(chosen) && !known.some(({ id }) => id === chosen) && <option value={chosen}>{t('filters.notFound')}</option>
  const subject = {
    signIns: t('securityRecord.kinds.signIns'),
    agents: t('admin.agents'),
    roles: t('admin.roles'),
    addons: t('addons.title'),
    slas: t('slas.title'),
    topics: t('admin.topics'),
    assetKinds: t('admin.kinds'),
    settings: t('securityRecord.kinds.settings'),
    customers: t('customers.title'),
    requesters: t('customers.requesters'),
    sites: t('sites.title'),
    assets: t('assets.title'),
    services: t('services.title'),
    imports: t('securityRecord.kinds.imports'),
    personalData: t('securityRecord.kinds.personalData'),
    exports: t('securityRecord.kinds.exports'),
    record: t('securityRecord.about.security_record'),
    tickets: t('securityRecord.category.tickets'),
    operation: t('securityRecord.category.operation'),
  }
  return (
    <>
      <div className="filter-row" role="group" aria-label={t('securityRecord.filters')}>
        {/* Days changed one after the other are one step for the browser's back. */}
        <PeriodDays from={filters.from} to={filters.to} problemOf={daysProblem} onChange={(days) => replace(href(days))} />
        <CompactSelect label={t('securityRecord.byWhom')} value={filters.by} onChange={(by) => go(href({ by }))}>
          <option value="">{t('filters.anyone')}</option>
          {byWhom.map((word) => <option key={word} value={word}>{t(`securityRecord.by.${word}`)}</option>)}
          {allAgents}
          {unknown(filters.by, choices?.agents ?? [])}
        </CompactSelect>
        <CompactSelect label={t('securityRecord.concerns')} value={filters.concerns} onChange={(concerns) => go(href({ concerns }))}>
          <option value="">{t('securityRecord.anything')}</option>
          {concerned.map((word) => <option key={word} value={word}>{t(`securityRecord.about.${word}`)}</option>)}
          {allAgents}
          <Named label={t('admin.roles')} list={roles(false)} />
          <Named label={t('securityRecord.removedRoles')} list={roles(true)} />
          {unknown(filters.concerns, choices ? [...choices.agents, ...choices.roles] : [])}
        </CompactSelect>
        <CompactSelect label={t('securityRecord.category')} value={filters.category}
          onChange={(value) => go(href({ category: categories.find((category) => category === value) ?? '' }))}>
          <option value="">{t('securityRecord.anyCategory')}</option>
          {categories.map((category) => <option key={category} value={category}>{t(`securityRecord.category.${category}`)}</option>)}
        </CompactSelect>
        <CompactSelect label={t('securityRecord.severity')} value={filters.severity}
          onChange={(value) => go(href({ severity: severities.find((severity) => severity === value) ?? '' }))}>
          <option value="">{t('securityRecord.anySeverity')}</option>
          {severities.map((severity) => <option key={severity} value={severity}>{t(`syslogServer.severity.${severity}`)}</option>)}
        </CompactSelect>
        <CompactSelect label={t('securityRecord.what')} value={filters.kind}
          onChange={(value) => go(href({ kind: kindNamed(value) }))}>
          <option value="">{t('securityRecord.anything')}</option>
          {securityRecordKinds.map(({ subject: about, kinds }) => (
            <optgroup key={about} label={subject[about]}>
              {kinds.map((kind) => <option key={kind} value={kind}>{kindWords(t, { kind })}</option>)}
            </optgroup>
          ))}
        </CompactSelect>
        {narrowed && (
          <button type="button" className="quiet" onClick={() => go(securityRecordHref(noSecurityRecordFilters))}>{t('filters.reset')}</button>
        )}
      </div>
      <Problem error={error} />
    </>
  )
}

/** The agents or the roles to choose among, under what they are. */
function Named({ label, list }: { label: string; list: { id: string; name: string }[] | undefined }) {
  return Boolean(list?.length) && (
    <optgroup label={label}>
      {list?.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
    </optgroup>
  )
}

/** One of the lines that stand under what a cell says. */
const underneath = (line: string, n: number) => <Fragment key={n}> <span className="muted">{line}</span></Fragment>

function Row({ entry }: { entry: SecurityRecordEntry }) {
  const i18n = useI18n()
  const { t, formatTime } = i18n
  const now = concernedNowWords(i18n, entry)
  const refused = entry.kind === 'agent.sign_in_failed' || entry.kind === 'agent.sign_in_refused'
  return (
    <tr>
      <td><time dateTime={entry.at}>{formatTime(entry.at)}</time></td>
      <td className="category">
        {t(`securityRecord.category.${entry.category}`)} <span className="muted">{t(`syslogServer.severity.${entry.severity}`)}</span>
      </td>
      <td className={refused ? 'what refused' : 'what'}>
        {kindWords(t, entry)}
        {[...detailWords(t, entry), ...tokenEndWords(i18n, entry), ...settingWords(i18n, entry), ...changeWords(i18n, entry), ...ticketWorkWords(i18n, entry), ...operationWords(i18n, entry), ...exportWords(i18n, entry)].map(underneath)}
      </td>
      <td className="name">{byWhomWords(t, entry)}</td>
      <td className="name">{now.name ?? concernsWords(t, entry)}{now.about.map(underneath)}</td>
      <td className="address">{entry.address ?? <span className="muted">—</span>}</td>
    </tr>
  )
}
