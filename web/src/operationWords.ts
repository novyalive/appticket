// How an entry of the activity record says how the product runs: the core's starts, stops and versions, what
// stopped working, why and for how long, what was removed at the end of its time and which settings are missing.
import type { RecordCategory, SecurityRecordEntry } from './api/client'
import { hoursWords } from './durationWords'
import type { I18n } from './i18n/translate'
import { categories, valueWords } from './securityRecordWords'

/** Why something does not work, in the words of the core (`faults::Reason`). */
const reasons = [
  'name_not_found', 'refused', 'no_answer', 'no_tls', 'certificate_of_another_authority', 'certificate_for_another_name',
  'certificate_out_of_date', 'certificate_not_accepted', 'certificate_asked_for', 'closed', 'never_closed',
  'credentials_refused', 'mailbox_not_opened', 'server_refused', 'messages_refused', 'unexpected_answer',
  'message_not_stored', 'authorities_not_read',
] as const

/** What ended a fault (`faults::EndedBy`). */
const ends = ['works_again', 'switched_off', 'removed', 'not_set', 'nothing_waits'] as const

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
