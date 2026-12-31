// How an entry of the activity record says what was done on a ticket: what it was before and after. What a
// reply or a note says is in no entry.
import type { Priority, SecurityRecordEntry, TicketState } from './api/client'
import type { components } from './api/schema'
import type { I18n } from './i18n/translate'
import { customerWords, valueWords } from './securityRecordWords'
import { waitingWords, type WaitsFor } from './waitingWords'

type Schemas = components['schemas']

/** The values that an entry of tickets holds, by the names the core gives them. */
interface Values extends Partial<WaitsFor> {
  state?: TicketState
  priority?: Priority
  origin?: Schemas['TicketOrigin']
  customer_id?: string
  /** By its place in the list, in English; null for none. */
  topic_path?: string | null
  /** Null for nobody. */
  assignee_name?: string | null
  because?: Schemas['UnassignedBecause']
}

/** What stands under an entry of tickets, a line for each value; nothing for the other categories. */
export function ticketWorkWords(
  words: Pick<I18n, 't' | 'locale'>,
  { category, before, after, customers }: Pick<SecurityRecordEntry, 'category' | 'before' | 'after' | 'customers'>,
): string[] {
  if (category !== 'tickets') return []
  const { t } = words
  const old = (before ?? {}) as Values
  const now = (after ?? {}) as Values
  const lines: string[] = []
  /** The value called `what`, when the entry has it, as `say` words it. */
  const value = <Field extends keyof Values>(field: Field, what: string, say: (value: Exclude<Values[Field], undefined>) => string) => {
    const worded = (of: Values) => (of[field] === undefined ? undefined : say(of[field] as Exclude<Values[Field], undefined>))
    lines.push(...valueWords(t, what, worded(old), worded(now)))
  }

  value('origin', t('statistics.origin'), (origin) => t(`statistics.origin.${origin}`))
  // Said whole: the state it goes to can have what it waits for.
  value('state', t('ticket.state'), (state) => t(`state.${state}`))
  const waits = (of: Values) => waitingWords({ waiting_reason: of.waiting_reason ?? null, agreed_date: of.agreed_date ?? null }, words) ?? undefined
  lines.push(...valueWords(t, t('ticket.waiting.reason'), waits(old), waits(now)))
  value('customer_id', t('filters.customer'), (id) => customerWords(t, [id], customers))
  value('priority', t('ticket.priority'), (priority) => t(`priority.${priority}`))
  value('topic_path', t('filters.topic'), (path) => path ?? t('securityRecord.setting.none'))
  value('assignee_name', t('ticket.assignee'), (name) => name ?? t('ticket.unassigned'))
  if (now.because) lines.push(t(`securityRecord.unassigned.${now.because}`))
  return lines
}
