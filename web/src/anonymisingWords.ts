// The words for anonymising a requester, and for a customer with its requesters: a language with genders or
// numbers does not say the two the same way.
import type { Key } from './i18n/catalog'

export type Whose = 'requester' | 'customer'

export const anonymisingWords = {
  requester: {
    hint: 'anonymising.requesterHint',
    notClosed: 'anonymising.notClosed',
    tickets: 'anonymising.tickets',
    messages: 'anonymising.messages',
    notes: 'anonymising.notes',
    stays: 'anonymising.stays',
    onOthers: 'anonymising.onOthers',
    titles: 'anonymising.titles',
    unclear: 'anonymising.unclear',
    unclearElsewhere: 'anonymising.unclearElsewhere',
    nobody: 'anonymising.nobody',
    type: 'anonymising.type',
    done: 'anonymising.done',
    gone: 'anonymising.gone',
    toCheck: 'anonymising.toCheck',
    keptHere: 'anonymising.keptHere',
  },
  customer: {
    hint: 'anonymising.customerHint',
    notClosed: 'anonymising.customerNotClosed',
    tickets: 'anonymising.customerTickets',
    messages: 'anonymising.customerMessages',
    notes: 'anonymising.customerNotes',
    stays: 'anonymising.customerStays',
    onOthers: 'anonymising.customerOnOthers',
    titles: 'anonymising.customerTitles',
    unclear: 'anonymising.customerUnclear',
    unclearElsewhere: 'anonymising.customerUnclearElsewhere',
    nobody: 'anonymising.customerNobody',
    type: 'anonymising.customerType',
    done: 'anonymising.customerBegun',
    gone: 'anonymising.customerGoesOn',
    toCheck: 'anonymising.customerToCheck',
    keptHere: 'anonymising.customerKeptHere',
  },
} as const satisfies Record<Whose, Record<string, Key>>
