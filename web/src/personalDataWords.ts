// What the retention times of personal data and what they concern read as, wherever Administration says it.
import type { DiscardedMessagesConcerned, PersonalDataConcerned, PersonalDataKept } from './api/client'
import { useI18n } from './i18n/context'
import { formattingLocale } from './i18n/locale'
import type { I18n } from './i18n/translate'
import { binaryNames, scaled } from './liveFormat'

/** The limits of the two times that the core and its database hold. */
export const limits = {
  months: { shortest: 1, longest: 120 },
  days: { shortest: 1, longest: 365 },
}

/** The time a field holds, or null while it holds none within the limits. */
export function timeIn(field: string, { shortest, longest }: { shortest: number; longest: number }): number | null {
  const time = Number(field)
  return /^[0-9]+$/.test(field) && time >= shortest && time <= longest ? time : null
}

type Reminder = 'admin.upgradeStepDue' | 'admin.anonymisingWaits' | 'admin.anonymisingOff' | 'admin.discardedWaits' | 'admin.discardedOff'

/** What is not anonymised by itself, a sentence each: nothing at all while the guided step is to be done. */
export function anonymisingReminders({ upgrade_step_due: due, retention, discarded_messages: discarded }:
  Pick<PersonalDataKept, 'upgrade_step_due' | 'retention' | 'discarded_messages'>): Reminder[] {
  if (due) return ['admin.upgradeStepDue']
  const reminders: Reminder[] = []
  if (retention.waits_to_be_confirmed) reminders.push('admin.anonymisingWaits')
  else if (!retention.on) reminders.push('admin.anonymisingOff')
  if (discarded.waits_to_be_confirmed) reminders.push('admin.discardedWaits')
  else if (!discarded.on) reminders.push('admin.discardedOff')
  return reminders
}

/** How much room `bytes` take, in short. */
export function roomWords(bytes: number, { locale }: Pick<I18n, 'locale'>): string {
  return scaled(bytes, 1024, binaryNames, new Intl.NumberFormat(formattingLocale(locale), { maximumFractionDigits: 1 }))
}

/** The times and the numbers in words, in the agent's language. */
export function useRetentionWords() {
  const { t } = useI18n()
  return {
    months: (count: number) => t('securityRecord.retention.months', { count }),
    days: (count: number) => t('discardedMessages.inDays', { count }),
    ticketsAndRequesters: ({ tickets, requesters }: PersonalDataConcerned) => ({
      tickets: t('personalData.tickets', { count: tickets }), requesters: t('personalData.requesters', { count: requesters }),
    }),
    messages: ({ messages }: DiscardedMessagesConcerned) => ({ messages: t('discardedMessages.messages', { count: messages }) }),
  }
}
