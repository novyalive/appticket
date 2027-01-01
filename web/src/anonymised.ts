// What stands for a ticket or a requester that is anonymised (docs/domain-rules.md, "Anonymising"): that
// it is and since which day, in the place of a title, of a name or of a text that is gone. The core's own
// words in those places, in English, are for who reads the API without `anonymised_at`.
import type { I18n } from './i18n/translate'
import { requesterLabel } from './people'

type Words = Pick<I18n, 't' | 'formatDate'>

interface Anonymised {
  /** Since when; null or missing while it is not. */
  anonymised_at?: string | null
}

/** A ticket's title, in any list or heading. */
export const ticketTitle = ({ t, formatDate }: Words, ticket: Anonymised & { title: string }) =>
  ticket.anonymised_at ? t('anonymised.ticket', { date: formatDate(ticket.anonymised_at) }) : ticket.title

/** What a requester is called, as `requesterLabel`. */
export const requesterCalled = (
  { t, formatDate }: Words, requester: Anonymised & { name?: string | null }, address?: string | null,
) => (requester.anonymised_at ? t('anonymised.requester', { date: formatDate(requester.anonymised_at) })
  : requesterLabel(t, requester.name, address))

/** The name a requester's avatar is made from: the same for all those who are anonymised. */
export const avatarName = ({ t }: Pick<I18n, 't'>, requester: Anonymised, name: string) =>
  (requester.anonymised_at ? t('anonymised.someone') : name)

/** A text written on a ticket, in the place of the one that is gone; null while it is there. */
export const textGone = ({ t, formatDate }: Words, entry: Anonymised) =>
  (entry.anonymised_at ? t('anonymised.text', { date: formatDate(entry.anonymised_at) }) : null)
