// How an entry of the record tells of a change to a customer, a requester, a site, an asset or a service, of an
// import and of what an add-on changed of its assets. The core keeps identifiers and the names of the fields
// only, never what a card holds, and gives with each entry what they are called now.
import type { SecurityRecordEntry } from './api/client'
import type { I18n } from './i18n/translate'
import { customerWords, valueWords } from './securityRecordWords'

type T = I18n['t']
type Mentioned = SecurityRecordEntry['mentioned'][number]

/** The fields of the cards, as the core names them. */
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
  from?: string
  until?: string
  address_from_requester_id?: string
  asset_id?: string
  into_asset_id?: string
  /** The add-on's name. */
  addon?: string
}

const told = new Set<SecurityRecordEntry['concerns']>(['customer', 'requester', 'site', 'asset', 'service', 'import'])

/** What stands under such an entry, a line each; nothing for the others. */
export function cardWords({ t, formatTime }: Pick<I18n, 't' | 'formatTime'>, entry: SecurityRecordEntry): string[] {
  const { kind, concerns, customers, mentioned } = entry
  if (!told.has(concerns) && kind !== 'addon.assets_changed') return []
  const old = (entry.before ?? {}) as Values
  const now = (entry.after ?? {}) as Values
  const lines: string[] = []
  const value = (what: string, is: string | undefined) => lines.push(...valueWords(t, what, undefined, is))
  const called = (id: string | undefined, otherwise: string) => {
    const it = mentioned.find((one) => one.id === id)
    return id && [it?.name ?? otherwise, ...becameWords(t, it)].join(', ')
  }

  if (now.fields) {
    const names = now.fields.map((name) => {
      const known = fields.find((field) => field === name)
      return known ? t(`securityRecord.card.field.${known}`) : name
    })
    lines.push(t('securityRecord.card.fields', { fields: names.join(', ') }))
  }
  const customer = (id: string | undefined) => id && customerWords(t, [id], customers)
  lines.push(...valueWords(t, t('filters.customer'), customer(old.customer_id), customer(now.customer_id)))
  if (now.from === 'incoming_mail' || now.from === 'portal') lines.push(t(`securityRecord.card.from.${now.from}`))
  const previous = called(now.address_from_requester_id, t('securityRecord.about.requester'))
  if (previous) lines.push(t('securityRecord.card.addressFrom', { requester: previous }))
  value(t('securityRecord.card.asset'), called(now.asset_id ?? now.into_asset_id, t('securityRecord.about.asset')))
  value(t('securityRecord.card.addon'), now.addon)

  for (const [doing, word] of Object.entries(doings) as [keyof typeof doings, (typeof doings)[keyof typeof doings]][]) {
    const counts = things.flatMap((thing) => {
      const count = now[thing]?.[doing]
      return count ? [t(`securityRecord.card.count.${thing}`, { count })] : []
    })
    if (counts.length) value(t(`securityRecord.card.${word}`), counts.join(', '))
  }
  if (now.from && now.until) {
    lines.push(t('securityRecord.card.period', { from: formatTime(now.from), until: formatTime(now.until) }))
  }
  return lines
}

/** What the entry concerns by the name it has now, with whose it is and what became of it since, a line each; nothing for what has the name of then. */
export function concernedNowWords(t: T, { concerns_id, mentioned }: Pick<SecurityRecordEntry, 'concerns_id' | 'mentioned'>): { name: string | null; about: string[] } {
  const it = mentioned.find(({ id }) => id === concerns_id)
  if (!it) return { name: null, about: [] }
  return {
    name: it.name ?? null,
    about: [...(it.customer_name ? [t('securityRecord.card.of', { customer: it.customer_name })] : []), ...becameWords(t, it)],
  }
}

function becameWords(t: T, it: Mentioned | undefined): string[] {
  switch (it?.became) {
    case 'offboarded': return [t('marker.offboarded')]
    case 'departed': return [t('marker.departed')]
    case 'merged': return [t('securityRecord.card.merged')]
    case 'retired': return [t('marker.retired')]
    default: return []
  }
}
