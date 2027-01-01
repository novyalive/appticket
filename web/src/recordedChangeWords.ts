// How an entry of the record tells of a change to a customer, a requester, a site, an asset or a service, of an
// import and of what an add-on changed of its assets. The core keeps identifiers and the names of the fields
// only, never what they hold, and gives with each entry what they are called now.
import { nameShown, requesterCalled } from './anonymised'
import type { SecurityRecordEntry } from './api/client'
import type { I18n } from './i18n/translate'
import { customerWords, valueWords } from './securityRecordWords'

type Mentioned = SecurityRecordEntry['mentioned'][number]

/** The fields that change, as the core names them: `FIELDS` in core/src/security_record/fields.rs, whose test reads this list. */
const fields = [
  'name', 'legal_name', 'tax_id', 'tax_country', 'address', 'phone', 'website', 'notes', 'sla', 'deadlines_to_respect_percent',
  'at_risk_below_percent', 'domains', 'phone_numbers', 'job_title', 'site', 'contact_address', 'serial_number', 'kind', 'holder',
  'description',
] as const

/** What an import has of a sort, or an add-on of its assets, in the order they are said. */
const things = ['customers', 'sites', 'requesters', 'assets'] as const
const doings = { created: 'added', edited: 'edited', brought_back: 'broughtBack', retired: 'retired', unlinked: 'unlinked' } as const
type Counts = Partial<Record<(typeof things)[number], Partial<Record<keyof typeof doings, number>>>>

/** The values that such an entry holds, by the names the core gives them. */
interface Values extends Counts {
  fields?: string[]
  customer_id?: string
  /** What the core made a requester for. */
  made_for?: string
  from?: string
  until?: string
  address_from_requester_id?: string
  asset_id?: string
  into_asset_id?: string
  /** Of an anonymising that the command line did again after a restore. */
  repeated?: boolean
  /** The add-on's name. */
  addon?: string
}

const told = new Set<SecurityRecordEntry['concerns']>(['customer', 'requester', 'site', 'asset', 'service', 'import'])

/** What it is called now; null for a requester without a name. Only those give `anonymised_at`. */
const nameNow = (words: Pick<I18n, 't' | 'formatDate'>, it: Mentioned) =>
  (it.anonymised_at ? requesterCalled(words, it) : it.name ? nameShown(words.t, it.name) : null)

/** What stands under such an entry, a line each; nothing for the others. */
export function changeWords(words: Pick<I18n, 't' | 'formatTime' | 'formatDate'>, entry: SecurityRecordEntry): string[] {
  const { t, formatTime } = words
  const { kind, concerns, customers, mentioned } = entry
  if (!told.has(concerns) && kind !== 'addon.assets_changed') return []
  const old = (entry.before ?? {}) as Values
  const now = (entry.after ?? {}) as Values
  const lines: string[] = []
  const value = (what: string, is: string | undefined) => lines.push(...valueWords(t, what, undefined, is))
  /** By the name of now, with what became of it since. */
  const called = (it: Mentioned) => [nameNow(words, it), it.became && t(`securityRecord.changed.since.${it.became}`)].filter(Boolean).join(', ')
  const find = (id: string) => mentioned.find((one) => one.id === id)

  if (now.fields) {
    const names = now.fields.map((name) => {
      const known = fields.find((field) => field === name)
      return known ? t(`securityRecord.changed.field.${known}`) : name
    })
    lines.push(t('securityRecord.changed.fields', { fields: names.join(', ') }))
  }
  const customer = (id: string | undefined) => id && customerWords(t, [id], customers)
  lines.push(...valueWords(t, t('filters.customer'), customer(old.customer_id), customer(now.customer_id)))
  if (now.made_for === 'incoming_mail' || now.made_for === 'portal') lines.push(t(`securityRecord.changed.madeFor.${now.made_for}`))
  if (now.address_from_requester_id) {
    const previous = find(now.address_from_requester_id)
    if (previous?.name) lines.push(t('securityRecord.changed.addressFrom', { requester: called(previous) }))
    else lines.push(t(previous ? 'securityRecord.changed.addressFromNameless' : 'securityRecord.changed.addressFromGone'))
  }
  const other = now.asset_id ?? now.into_asset_id
  if (other) {
    const asset = find(other)
    value(t('securityRecord.changed.asset'), asset ? called(asset) : t('securityRecord.changed.since.gone'))
  }
  value(t('securityRecord.changed.addon'), now.addon)
  if (now.repeated) lines.push(t('securityRecord.changed.repeated'))

  for (const [doing, word] of Object.entries(doings) as [keyof typeof doings, (typeof doings)[keyof typeof doings]][]) {
    const counts = things.flatMap((thing) => {
      const count = now[thing]?.[doing]
      return count ? [t(`securityRecord.changed.count.${thing}`, { count })] : []
    })
    if (counts.length) value(t(`securityRecord.changed.${word}`), counts.join(', '))
  }
  if (now.from && now.until) {
    lines.push(t('securityRecord.changed.period', { from: formatTime(now.from), until: formatTime(now.until) }))
  }
  return lines
}

/**
 * What the entry concerns by the name it has now, with whose it is and what became of it since, a line each; nothing
 * for what has the name of then.
 */
export function concernedNowWords(
  words: Pick<I18n, 't' | 'formatDate'>,
  { concerns, concerns_id, mentioned }: Pick<SecurityRecordEntry, 'concerns' | 'concerns_id' | 'mentioned'>,
): { name: string | null; about: string[] } {
  const { t } = words
  if (!concerns_id || !told.has(concerns)) return { name: null, about: [] }
  const it = mentioned.find(({ id }) => id === concerns_id)
  if (!it) return { name: null, about: [t('securityRecord.changed.gone')] }
  const about = it.customer_name ? [t('securityRecord.changed.of', { customer: nameShown(t, it.customer_name) })] : []
  switch (it.became) {
    case 'offboarded': about.push(t('marker.offboarded')); break
    case 'departed': about.push(t('marker.departed')); break
    case 'merged': about.push(t('securityRecord.changed.merged')); break
    // In a language with genders a site is of another than an asset or a service.
    case 'retired': about.push(t(concerns === 'site' ? 'securityRecord.changed.siteRetired' : 'marker.retired')); break
  }
  return { name: nameNow(words, it), about }
}
