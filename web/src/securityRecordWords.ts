// How an entry of the activity record reads in Administration; what a setting was before and after is in
// recordedSettingWords.ts, what happened to customers, requesters, sites, assets and services in
// recordedChangeWords.ts, what was done on a ticket in ticketWorkWords.ts, and how the product runs in
// operationWords.ts. The API and this code go on calling the whole record by its first category, security.
import { nameShown } from './anonymised'
import type { RecordCategory, SecurityRecordEntry, SyslogSeverity } from './api/client'
import type { I18n } from './i18n/translate'
import type { components } from './api/schema'
import { inLocale } from './i18n/locale'
import { dayWords, periodWords } from './statisticsWords'

type T = I18n['t']
type Permission = components['schemas']['Permission']
type Kind = SecurityRecordEntry['kind']

/** What happened. */
export const kindWords = (t: T, { kind }: Pick<SecurityRecordEntry, 'kind'>): string =>
  t(`securityRecord.kind.${kind}`)

/**
 * What each kind of entry is about, in the order the filter offers them: a kind the core gains does not
 * compile until it is here.
 */
const subjects = {
  'agent.signed_in': 'signIns',
  'agent.sign_in_failed': 'signIns',
  'agent.sign_in_code_failed': 'signIns',
  'agent.recovery_code_used': 'signIns',
  'agent.sign_in_refused': 'signIns',
  'agent.signed_out': 'signIns',
  'agent.added': 'agents',
  'agent.edited': 'agents',
  'agent.role_changed': 'agents',
  'agent.customer_access_changed': 'agents',
  'agent.password_changed': 'agents',
  'agent.password_reset': 'agents',
  'agent.password_link_sent': 'agents',
  'agent.password_chosen_with_link': 'agents',
  'agent.password_removed': 'agents',
  'agent.two_step_set_up': 'agents',
  'agent.two_step_app_changed': 'agents',
  'agent.recovery_codes_made': 'agents',
  'agent.two_step_removed': 'agents',
  'agent.two_step_reset': 'agents',
  'agent.identity_linked': 'agents',
  'agent.identity_unlinked': 'agents',
  'agent.deactivated': 'agents',
  'agent.reactivated': 'agents',
  'new_agents.customer_access_changed': 'agents',
  'role.created': 'roles',
  'role.renamed': 'roles',
  'role.permissions_changed': 'roles',
  'role.made_default': 'roles',
  'role.removed': 'roles',
  'addon.registered': 'addons',
  'addon.switched_on': 'addons',
  'addon.switched_off': 'addons',
  'addon.url_changed': 'addons',
  'addon.secrets_issued': 'addons',
  'addon.token_ended': 'addons',
  'local_sign_in.switched_on': 'settings',
  'local_sign_in.switched_off': 'settings',
  'local_sign_in.sessions_ended': 'settings',
  'portal_email_link.switched_on': 'settings',
  'portal_email_link.switched_off': 'settings',
  'portal_email_link.sessions_ended': 'settings',
  'installation_key.replaced': 'settings',
  'figures_per_agent.turned_on': 'settings',
  'figures_per_agent.turned_off': 'settings',
  'ticket_work_recording.turned_on': 'record',
  'ticket_work_recording.turned_off': 'record',
  'security_record.retention_changed': 'record',
  'sla.created': 'slas',
  'sla.renamed': 'slas',
  'sla.edited': 'slas',
  'sla.made_default': 'slas',
  'sla.retired': 'slas',
  'sla_settings.changed': 'slas',
  'inbox_time_limit.changed': 'settings',
  'new_ticket_limit.changed': 'settings',
  'topic.created': 'topics',
  'topic.renamed': 'topics',
  'topic.moved': 'topics',
  'topic.visibility_changed': 'topics',
  'topic.retired': 'topics',
  'topic.brought_back': 'topics',
  'asset_kind.created': 'assetKinds',
  'asset_kind.edited': 'assetKinds',
  'addon.display_name_changed': 'addons',
  'live_details_order.changed': 'addons',
  'customer.created': 'customers',
  'customer.edited': 'customers',
  'customer.domain_added': 'customers',
  'customer.domain_removed': 'customers',
  'customer.reference_added': 'customers',
  'customer.reference_removed': 'customers',
  'customer.offboarded': 'customers',
  'customer.brought_back': 'customers',
  'customer.anonymising_began': 'personalData',
  'customer.anonymised': 'personalData',
  'requester.created': 'requesters',
  'requester.edited': 'requesters',
  'requester.address_added': 'requesters',
  'requester.address_removed': 'requesters',
  'requester.made_key_requester': 'requesters',
  'requester.no_longer_key_requester': 'requesters',
  'requester.merged': 'requesters',
  'requester.moved': 'requesters',
  'requester.departed': 'requesters',
  'requester.brought_back': 'requesters',
  'requester.anonymised': 'personalData',
  'requester.exported': 'exports',
  'personal_data.retention_changed': 'personalData',
  'personal_data.upgrade_step_confirmed': 'personalData',
  'personal_data.anonymised': 'personalData',
  'site.created': 'sites',
  'site.edited': 'sites',
  'site.retired': 'sites',
  'asset.created': 'assets',
  'asset.edited': 'assets',
  'asset.retired': 'assets',
  'asset.linked_into': 'assets',
  'asset.addon_linked': 'assets',
  'asset.link_proposal_discarded': 'assets',
  'addon.assets_changed': 'assets',
  'service.created': 'services',
  'service.edited': 'services',
  'service.retired': 'services',
  'service.customer_added': 'services',
  'service.customer_removed': 'services',
  'service.asset_added': 'services',
  'service.asset_removed': 'services',
  'import.applied': 'imports',
  'ticket.passage_removed': 'personalData',
  'syslog_server.set_up': 'record',
  'syslog_server.changed': 'record',
  'syslog_server.removed': 'record',
  'security_record.exported': 'exports',
  'statistics.exported': 'exports',
  'ticket.opened': 'tickets',
  'ticket.state_changed': 'tickets',
  'ticket.waiting_reason_changed': 'tickets',
  'ticket.priority_changed': 'tickets',
  'ticket.topic_changed': 'tickets',
  'ticket.assignee_changed': 'tickets',
  'ticket.customer_changed': 'tickets',
  'ticket.reply_sent': 'tickets',
  'ticket.note_added': 'tickets',
  'core.started': 'operation',
  'core.stopped': 'operation',
  'core.stopped_unexpectedly': 'operation',
  'core.upgraded': 'operation',
  'database.fault_began': 'operation',
  'database.fault_ended': 'operation',
  'mail_reading.fault_began': 'operation',
  'mail_reading.fault_ended': 'operation',
  'mail_sending.fault_began': 'operation',
  'mail_sending.fault_ended': 'operation',
  'addon.fault_began': 'operation',
  'addon.fault_ended': 'operation',
  'addon.events_undelivered': 'operation',
  'syslog_server.fault_began': 'operation',
  'syslog_server.fault_ended': 'operation',
  'security_record.entries_removed': 'operation',
  'setting.missing': 'operation',
  'setting.given': 'operation',
  'installation_key.mismatch_began': 'operation',
  'installation_key.mismatch_ended': 'operation',
} as const satisfies Record<Kind, string>

/** The kinds of entry to filter on, by what they are about. */
export const securityRecordKinds = ([
  'signIns', 'agents', 'roles', 'addons', 'slas', 'topics', 'assetKinds', 'settings',
  'customers', 'requesters', 'sites', 'assets', 'services', 'imports', 'personalData', 'exports', 'record', 'tickets', 'operation',
] as const).map((subject) => (
  { subject, kinds: (Object.keys(subjects) as Kind[]).filter((kind) => subjects[kind] === subject) }))

/** The kind of entry that `written` names, '' for none. */
export const kindNamed = (written: string): Kind | '' =>
  securityRecordKinds.flatMap(({ kinds }) => kinds).find((kind) => kind === written) ?? ''

/** The values that an entry of a change holds, by the names the core gives them. */
interface Values {
  recovery_codes_left?: number
  name?: string
  email?: string
  role_name?: string
  permissions?: Permission[]
  customer_access?: { kind: 'all' | 'none' } | { kind: 'list'; customer_ids: string[] }
  has_local_password?: boolean
  identity_providers?: string[]
  /** Without a user name, password, query and fragment; null for one that could not be read. */
  url?: string | null
  events?: string[]
  scopes?: string[]
  sessions_ended?: number
  host?: string
  port?: number
  encrypted?: boolean
  /** Of the syslog server before: false when it did not confirm that it received the entry of its own change. */
  confirmed_this_entry?: boolean
  authority_fingerprints?: string[]
  lowest_severity?: SyslogSeverity
  categories?: RecordCategory[]
  waiting_left_out?: Partial<Record<RecordCategory, number>>
  /** Of a passage removed, what it was in: one of the two. */
  message_id?: string
  note_id?: string
  also_on_tickets?: number[]
}

type Detailed = Pick<SecurityRecordEntry,
  'category' | 'kind' | 'by_whom' | 'refused_for' | 'known_browser' | 'sign_in_method' | 'before' | 'after' | 'customers'>

/**
 * What stands under it, a line each: for which limits attempts began to be refused and whether the browser
 * was a known one, which the entries from before do not say, or how the sign-in was made or tried; for a
 * change, what it was before and after. Nothing for what its kind says whole, for an export, which
 * {@link exportWords} tells of, and for the other categories, which `settingWords`, `ticketWorkWords` and
 * `operationWords` do.
 */
export function detailWords(t: T, entry: Detailed): string[] {
  const { refused_for, known_browser, sign_in_method } = entry
  if (refused_for?.length) {
    const limit = refused_for.length > 1 ? 'both' : refused_for[0]
    const lines = [t(`securityRecord.refusedFor.${limit}`)]
    if (known_browser === true) lines.push(t('securityRecord.knownBrowser.yes'))
    if (known_browser === false) lines.push(t('securityRecord.knownBrowser.no'))
    return lines
  }
  if (sign_in_method) return [t(`securityRecord.method.${sign_in_method}`)]
  if (entry.kind === 'security_record.retention_changed') {
    const ofOthers = entry.after?.other_entries_retention_months !== undefined
    const months = (values: SecurityRecordEntry['before']) =>
      t('securityRecord.retention.months', { count: Number(ofOthers ? values?.other_entries_retention_months : values?.retention_months) })
    return [
      t(ofOthers ? 'securityRecord.retention.others' : 'securityRecord.retention.security'),
      t('securityRecord.retention.changed', { before: months(entry.before), after: months(entry.after) }),
    ]
  }
  if (entry.kind.startsWith('personal_data.')) return personalDataWords(t, entry)
  return isExport(entry) || entry.category !== 'security' ? [] : changeWords(t, entry)
}

/** What changed of anonymising by itself, of tickets and requesters or of discarded messages, or how many were. */
function personalDataWords(t: T, { before, after }: Detailed): string[] {
  const old = (before ?? {}) as PersonalDataValues
  const now = (after ?? {}) as PersonalDataValues
  const state = (on: boolean | undefined) => (on === undefined ? undefined : t(on ? 'personalData.on' : 'personalData.off'))
  const confirmed = (is: boolean | undefined) =>
    (is === undefined ? undefined : t(is ? 'personalData.confirmed' : 'personalData.waits'))
  const months = (count: number | undefined) => (count === undefined ? undefined : t('securityRecord.retention.months', { count }))
  const days = (count: number | undefined) => (count === undefined ? undefined : t('discardedMessages.inDays', { count }))
  const number = (key: 'personalData.tickets' | 'personalData.requesters' | 'discardedMessages.messages' | 'originals.count', count: number | undefined) =>
    (count ? [t(key, { count })] : [])
  // The guided step tells how both are set, changed or not.
  const values = (what: string, was: string | undefined, is: string | undefined) => valueWords(t, what, was === is ? undefined : was, is)
  return [
    ...values(t('personalData.byItself'), state(old.on) ?? confirmed(old.confirmed), state(now.on) ?? confirmed(now.confirmed)),
    ...values(t('personalData.retention'), months(old.retention_months), months(now.retention_months)),
    ...values(t('discardedMessages.byItself'), state(old.discarded_on) ?? confirmed(old.discarded_confirmed),
      state(now.discarded_on) ?? confirmed(now.discarded_confirmed)),
    ...values(t('discardedMessages.retention'), days(old.discarded_retention_days), days(now.discarded_retention_days)),
    ...number('personalData.tickets', now.tickets),
    ...number('personalData.requesters', now.requesters),
    ...number('discardedMessages.messages', now.discarded_messages),
    ...number('originals.count', now.originals),
  ]
}

interface PersonalDataValues {
  on?: boolean
  /** Whether it no longer waited for an agent to confirm it. */
  confirmed?: boolean
  retention_months?: number
  discarded_on?: boolean
  discarded_confirmed?: boolean
  discarded_retention_days?: number
  tickets?: number
  requesters?: number
  discarded_messages?: number
  originals?: number
}

/** The value called `what`, from what it was to what it is, or as it is when it was not there; nothing without either. */
export function valueWords(t: T, what: string, was: string | undefined, is: string | undefined): string[] {
  if (was !== undefined && is !== undefined) return [t('securityRecord.value.changed', { what, before: was, after: is })]
  const value = was ?? is
  return value === undefined ? [] : [t('securityRecord.value.whole', { what, value })]
}

const isExport = ({ kind }: Pick<SecurityRecordEntry, 'kind'>) => subjects[kind] === 'exports'

function changeWords(t: T, { kind, by_whom, before, after, customers }: Detailed): string[] {
  const old = (before ?? {}) as Values
  const now = (after ?? {}) as Values
  const lines: string[] = []
  const value = (what: string, was: string | undefined, is: string | undefined) => {
    lines.push(...valueWords(t, what, was, is))
  }
  /** What a list gained and lost: said apart, so that nobody compares two long ones by eye. */
  const gainedAndLost = <Item>(was: Item[], is: Item[], words: (items: Item[]) => string) => {
    const gained = is.filter((item) => !was.includes(item))
    const lost = was.filter((item) => !is.includes(item))
    if (gained.length) lines.push(t('securityRecord.value.added', { values: words(gained) }))
    if (lost.length) lines.push(t('securityRecord.value.removed', { values: words(lost) }))
  }

  value(t('agents.name'), old.name, now.name)
  value(t('agents.email'), old.email, now.email)
  value(t('agents.role'), old.role_name, now.role_name)

  const permissions = (held: Permission[]) =>
    held.map((permission) => t(`permission.${permission}`)).join(', ')
  if (old.permissions && now.permissions) {
    gainedAndLost(old.permissions, now.permissions, permissions)
  } else {
    const held = old.permissions ?? now.permissions
    if (held?.length === 0) lines.push(t('securityRecord.noPermission'))
    else if (held) value(t('securityRecord.permissions'), undefined, permissions(held))
  }

  const [was, is] = [old.customer_access, now.customer_access]
  if (was?.kind === 'list' && is?.kind === 'list') {
    gainedAndLost(was.customer_ids, is.customer_ids, (ids) => customerWords(t, ids, customers))
  } else {
    value(t('agents.customerAccess'), accessWords(t, was, customers), accessWords(t, is, customers))
  }

  if (kind === 'agent.added') {
    lines.push(t(now.has_local_password ? 'securityRecord.method.password' : 'securityRecord.withoutPassword'))
  } else if (kind === 'agent.password_reset' && !old.has_local_password) {
    lines.push(t('securityRecord.firstPassword'))
  } else if (kind === 'agent.recovery_code_used' && now.recovery_codes_left !== undefined) {
    lines.push(t('twoStep.left', { count: now.recovery_codes_left }))
  }

  if (old.identity_providers && now.identity_providers) {
    const [linkedBefore, linkedNow] = [old.identity_providers, now.identity_providers]
    const changed = [
      ...linkedNow.filter((provider) => !linkedBefore.includes(provider)),
      ...linkedBefore.filter((provider) => !linkedNow.includes(provider)),
    ]
    value(t('agents.signIn.identityProvider'), undefined, changed.join(', '))
  }

  if (old.url && old.url === now.url) {
    lines.push(t('securityRecord.value.whole', { what: t('securityRecord.url'), value: now.url }), t('securityRecord.urlPartNotKept'))
  } else {
    value(t('securityRecord.url'), old.url ?? undefined, now.url ?? undefined)
  }
  value(t('addons.events'), undefined, now.events?.join(', ') || undefined)
  value(t('addons.scopes'), undefined, now.scopes?.join(', ') || undefined)
  if (kind === 'addon.registered') lines.push(t('securityRecord.kind.addon.secrets_issued'))
  if (now.sessions_ended !== undefined) lines.push(t('securityRecord.sessionsEnded', { count: now.sessions_ended }))

  value(t('syslogServer.host'), old.host, now.host)
  value(t('syslogServer.port'), old.port?.toString(), now.port?.toString())
  const connection = (encrypted: boolean | undefined) =>
    encrypted === undefined ? undefined : t(encrypted ? 'syslogServer.encrypted' : 'syslogServer.unencrypted')
  value(t('syslogServer.connection'), connection(old.encrypted), connection(now.encrypted))
  const authority = (fingerprints: string[] | undefined) => fingerprints && (
    fingerprints.join(', ') || t('syslogServer.publicAuthorities')
  )
  // Without encryption no certificate is checked.
  if (old.encrypted !== false && now.encrypted !== false) {
    value(t('syslogServer.authority'), authority(old.authority_fingerprints), authority(now.authority_fingerprints))
  }
  const severity = (lowest: SyslogSeverity | undefined) => lowest && t(`syslogServer.severity.${lowest}`)
  value(t('syslogServer.lowest'), severity(old.lowest_severity), severity(now.lowest_severity))
  const sent = (categories: RecordCategory[] | undefined) => categories && categoriesWords(t, categories)
  value(t('syslogServer.categories'), sent(old.categories), sent(now.categories))
  const leftOut = categories.flatMap((category) => {
    const waited = now.waiting_left_out?.[category]
    return waited ? [t('securityRecord.waitingOfCategory', { category: t(`securityRecord.category.${category}`), number: String(waited) })] : []
  })
  if (leftOut.length > 0) lines.push(t('securityRecord.waitingLeftOut', { entries: leftOut.join(', ') }))
  if (kind === 'ticket.passage_removed') {
    lines.push(t(now.note_id ? 'securityRecord.passage.fromNote' : 'securityRecord.passage.fromMessage'))
    if (now.also_on_tickets?.length) {
      lines.push(t('securityRecord.passage.alsoOn', { tickets: now.also_on_tickets.map((number) => `#${number}`).join(', ') }))
    }
  }
  if (old.confirmed_this_entry === false) lines.push(t('securityRecord.serverDidNotConfirm'))

  // The core changes an agent by itself only as they sign in through the identity provider.
  if (by_whom === 'core' && kind.startsWith('agent.')) lines.push(t('securityRecord.atSignIn'))
  return lines
}

/** The end of an add-on's token, in the entry that it was made with one and in the one that it ended. */
export function tokenEndWords({ t, formatTime }: Pick<I18n, 't' | 'formatTime'>, { after }: Pick<SecurityRecordEntry, 'after'>): string[] {
  const end = (after as { token_ends_at?: string } | null)?.token_ends_at
  return valueWords(t, t('securityRecord.tokenEnds'), undefined, end && formatTime(end))
}

type Schemas = components['schemas']

/** What an entry of an export holds in `after`: what it was asked for with, and of the statistics which customers they could tell of. */
interface Exported {
  from?: string
  to?: string
  by_agent_id?: string
  by_name?: string
  by_whom?: Schemas['ByWhom']
  concerns_id?: string
  concerns_name?: string
  concerns?: Schemas['Concerns']
  kind?: Kind
  category?: RecordCategory
  severity?: SyslogSeverity
  customer_id?: string
  customer_access?: Values['customer_access']
  topic_id?: string
  topic_path?: Record<string, string>
  priority?: Schemas['Priority']
  origin?: Schemas['TicketOrigin']
  agent_id?: string
  agent_name?: string
  hours?: 'sla' | 'clock'
  for_customer?: boolean
  form?: 'csv' | 'pdf'
}

/** What an export covers, a line each: its days, its filters, the customers the agent could see and how it was made. Nothing for an entry that is no export. */
export function exportWords({ t, locale }: Pick<I18n, 't' | 'locale'>, entry: SecurityRecordEntry): string[] {
  if (!isExport(entry)) return []
  const { after, customers } = entry
  const asked = (after ?? {}) as Exported
  const { from, to } = asked
  const days = from && to ? periodWords({ from, to }, locale)
    : from ? t('securityRecord.export.from', { day: dayWords(from, locale) })
      : to ? t('securityRecord.export.to', { day: dayWords(to, locale) }) : t('securityRecord.export.everyDay')
  const filters: string[] = []
  const filter = (what: string, value: string | undefined) => {
    if (value) filters.push(t('securityRecord.value.whole', { what, value }))
  }
  /** What a filter chose by its id: named as the entry has it, or not found when it was nobody's then. */
  const chosen = (id: string | undefined, name: string | undefined) => id && (name ?? t('filters.notFound'))
  filter(t('securityRecord.byWhom'), chosen(asked.by_agent_id, asked.by_name) ?? (asked.by_whom && t(`securityRecord.by.${asked.by_whom}`)))
  filter(t('securityRecord.concerns'),
    chosen(asked.concerns_id, asked.concerns_name) ?? (asked.concerns && t(`securityRecord.about.${asked.concerns}`)))
  filter(t('securityRecord.what'), asked.kind && t(`securityRecord.kind.${asked.kind}`))
  filter(t('securityRecord.category'), asked.category && t(`securityRecord.category.${asked.category}`))
  filter(t('securityRecord.severity'), asked.severity && t(`syslogServer.severity.${asked.severity}`))
  filter(t('filters.customer'), asked.customer_id && customerWords(t, [asked.customer_id], customers))
  filter(t('filters.topic'), chosen(asked.topic_id, asked.topic_path && inLocale(asked.topic_path, locale)))
  filter(t('ticket.priority'), asked.priority && t(`priority.${asked.priority}`))
  filter(t('statistics.origin'), asked.origin && t(`statistics.origin.${asked.origin}`))
  filter(t('statistics.agent'), chosen(asked.agent_id, asked.agent_name))
  const access = accessWords(t, asked.customer_access, customers)
  return [
    days,
    ...(filters.length ? filters : [t('securityRecord.export.noFilter')]),
    ...(access ? [t('securityRecord.value.whole', { what: t('agents.customerAccess'), value: access })] : []),
    ...(asked.hours ? [t(`statistics.hours.${asked.hours}`)] : []),
    ...(asked.for_customer ? [t('statistics.report')] : []),
    ...(asked.form ? [t(`securityRecord.export.${asked.form}`)] : []),
  ]
}

/** A customer access, with its customers by the names they have now. */
function accessWords(t: T, access: Values['customer_access'], customers: SecurityRecordEntry['customers']): string | undefined {
  if (access?.kind === 'all') return t('securityRecord.allCustomers')
  return access && customerWords(t, access.kind === 'list' ? access.customer_ids : [], customers)
}

/** The customers `ids` by the names they have now, those no longer there by how many they are. */
export function customerWords(t: T, ids: string[], customers: SecurityRecordEntry['customers']): string {
  const names = customers.filter((customer) => ids.includes(customer.id)).map((customer) => nameShown(t, customer.name))
  const gone = ids.length - names.length
  if (gone > 0) names.push(t('securityRecord.customersGone', { count: gone }))
  return names.length ? names.join(', ') : t('securityRecord.noCustomer')
}

/** The words that filter on whoever acted of a sort, and on whatever an entry can concern of one; a new one does not compile until it is here. */
export const byWhom = Object.keys({
  agent: true, command_line: true, core: true, addon: true, message: true, nobody: true,
} satisfies Record<Schemas['ByWhom'], true>) as Schemas['ByWhom'][]
export const concerned = Object.keys({
  agent: true, unknown_account: true, role: true, new_agents: true, addon: true, local_sign_in: true,
  portal_email_link: true, figures_per_agent: true, ticket_work_recording: true, security_record: true, statistics: true, syslog_server: true,
  sla: true, sla_settings: true, inbox_time_limit: true, new_ticket_limit: true, topic: true, asset_kind: true, live_details_order: true,
  core: true, database: true, mail_reading: true, mail_sending: true, setting: true,
  ticket: true, customer: true, requester: true, site: true, asset: true, service: true, personal_data: true, import: true,
} satisfies Record<Schemas['Concerns'], true>) as Schemas['Concerns'][]

/** Every category, that of security first; a new one does not compile until it is here. */
export const categories = Object.keys({
  security: true, configuration: true, tickets: true, operation: true,
} satisfies Record<RecordCategory, true>) as RecordCategory[]
/** From the most severe, as RFC 5424 orders them. */
export const severities: SyslogSeverity[] = ['critical', 'error', 'warning', 'notice', 'informational']

export const categoriesWords = (t: T, some: readonly RecordCategory[]): string =>
  categories.filter((category) => some.includes(category)).map((category) => t(`securityRecord.category.${category}`)).join(', ')

/** Who did it: an agent, or the add-on that worked on a ticket, by the name they had, or whoever else it was. */
export const byWhomWords = (t: T, { by_whom, by_name }: Pick<SecurityRecordEntry, 'by_whom' | 'by_name'>): string =>
  by_name ?? t(by_whom === 'addon' ? 'securityRecord.addonItself' : `securityRecord.by.${by_whom}`)

/** What it concerns, by the name it had, a ticket by its number; an account that no agent has, and what there is one of, are only said to be so. */
export const concernsWords = (
  t: T,
  { concerns, concerns_name }: Pick<SecurityRecordEntry, 'concerns' | 'concerns_name'>,
): string => {
  if (!concerns_name) return t(`securityRecord.about.${concerns}`)
  return concerns === 'ticket' ? `#${concerns_name}` : concerns_name
}
