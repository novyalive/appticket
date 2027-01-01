// What stands for what is anonymised (docs/domain-rules.md, "Anonymising"): for a ticket or a requester, that
// it is and since which day, in the place of a title, of a name or of a text that is gone; for a customer, a
// site or an asset, a name with a number. The core's own words in those places, in English, are for who reads
// the API.
import type { Key } from './i18n/catalog'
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

const numbered = {
  customer: 'anonymised.customer',
  site: 'anonymised.site',
  asset: 'anonymised.asset',
} as const satisfies Record<string, Key>

/**
 * What a customer, a site or an asset is called: `name`, which once it is anonymised is the core's own words with
 * the number that tells it from the others. The core gives that name to no other.
 */
export const nameShown = (t: I18n['t'], name: string) => {
  const [, what, number] = /^Anonymised (customer|site|asset) (\d+)$/.exec(name) ?? []
  return what ? t(numbered[what as keyof typeof numbered], { number }) : name
}
