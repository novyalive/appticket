// How an entry of the activity record says how the product runs: the core's starts, stops and versions, what
// stopped working, why and for how long, what was removed at the end of its time and which settings are missing.
import type { RecordCategory, SecurityRecordEntry } from './api/client'
import type { components } from './api/schema'
import { hoursWords } from './durationWords'
import type { I18n } from './i18n/translate'
import { categories, valueWords } from './securityRecordWords'

type Schemas = components['schemas']

/** Why something does not work; a new reason does not compile until it is here. */
const reasons = Object.keys({
  name_not_found: true, refused: true, no_answer: true, no_tls: true, certificate_of_another_authority: true,
  certificate_for_another_name: true, certificate_out_of_date: true, certificate_not_accepted: true,
  certificate_asked_for: true, closed: true, never_closed: true, credentials_refused: true, mailbox_not_opened: true,
  server_refused: true, messages_refused: true, unexpected_answer: true, message_not_stored: true,
  authorities_not_read: true,
} satisfies Record<Schemas['FaultReason'], true>) as Schemas['FaultReason'][]

/** What ended a fault; a new one does not compile until it is here. */
const ends = Object.keys({
  works_again: true, switched_off: true, removed: true, not_set: true, nothing_waits: true,
} satisfies Record<Schemas['FaultEndedBy'], true>) as Schemas['FaultEndedBy'][]

/** The values that an entry of operation holds, by the names the core gives them. */
interface Values {
  /** Null when it is not known. */
  version?: string | null
  last_seen_at?: string
  migrations?: { first: number; last: number; count: number }
  failing_since?: string
  reason?: string
  lasted_seconds?: number
  ended_by?: string
  events?: number
  in_all?: number
  removed?: Partial<Record<RecordCategory, number>>
  setting?: string
}

/** What stands under an entry of operation, a line for each value; nothing for the other categories. */
export function operationWords(
  { t, formatTime, formatNumber }: Pick<I18n, 't' | 'formatTime' | 'formatNumber'>,
  { category, before, after }: Pick<SecurityRecordEntry, 'category' | 'before' | 'after'>,
): string[] {
  if (category !== 'operation') return []
  const old = (before ?? {}) as Values
  const now = (after ?? {}) as Values
  const lines: string[] = []

  lines.push(...valueWords(t, t('securityRecord.operation.version'), old.version ?? undefined, now.version ?? undefined))
  if (now.last_seen_at) lines.push(t('securityRecord.operation.lastSeen', { time: formatTime(now.last_seen_at) }))
  if (now.migrations) {
    const { first, last, count } = now.migrations
    lines.push(t('securityRecord.operation.migrations', { count, first: String(first), last: String(last) }))
  }

  const reason = reasons.find((known) => known === now.reason)
  if (reason) lines.push(t(`securityRecord.reason.${reason}`))
  const end = ends.find((known) => known === now.ended_by)
  if (end) lines.push(t(`securityRecord.endedBy.${end}`))
  if (now.failing_since) {
    const since = formatTime(now.failing_since)
    lines.push(now.lasted_seconds === undefined
      ? t('securityRecord.operation.failingSince', { since })
      : t('securityRecord.operation.lasted', { since, time: hoursWords(now.lasted_seconds, { t, formatNumber }) }))
  }

  if (now.events !== undefined) {
    lines.push(t('securityRecord.operation.undelivered', { count: now.events, inAll: formatNumber(now.in_all ?? now.events) }))
  }
  const removed = categories.flatMap((of) => {
    const number = now.removed?.[of]
    return number ? [t('securityRecord.waitingOfCategory', { category: t(`securityRecord.category.${of}`), number: formatNumber(number) })] : []
  })
  if (removed.length > 0) lines.push(removed.join(', '))
  // The entry says beside it that it concerns a setting.
  if (now.setting) lines.push(now.setting)
  return lines
}
