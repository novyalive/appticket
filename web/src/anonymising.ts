// What the panel that anonymises someone (AnonymisePanel.tsx) and the page after it need to know of what it
// concerns (docs/domain-rules.md, "Anonymising").
import { Refused, type AnonymisingConcerns, type AnonymisingPreview, type CustomerAnonymisingPreview } from './api/client'

/** What anonymising a requester or a customer concerns, as the core gives it. */
export type Preview = AnonymisingPreview | CustomerAnonymisingPreview

/** Since when it is anonymised or, for a customer, since it began, after which nothing stops it; null before. */
export const doneSince = (preview: Preview) =>
  ('anonymising_since' in preview ? preview.anonymising_since : preview.anonymised_at)

/** Whether `typed` is the name shown to be typed: as the core takes it, but for spaces at the ends or doubled. */
export const isTheName = (typed: string, name: string) => typed.trim().split(/\s+/).join(' ') === name

/** Whether nothing is missing for a requester to be anonymised, and they are not already. */
export const canBeAnonymised = ({ departed_at, anonymised_at, not_closed }: AnonymisingPreview) =>
  departed_at !== null && anonymised_at === null && not_closed.length === 0

/** Whether nothing is missing for a customer to be anonymised, and it has not begun already. */
export const customerCanBeAnonymised = (
  { is_help_desk, offboarded_at, anonymising_since, not_closed, nested_in_others }: CustomerAnonymisingPreview,
) => !is_help_desk && offboarded_at !== null && anonymising_since === null && not_closed.length === 0 && nested_in_others.length === 0

/**
 * Whether a confirmation that ended with `error` is sure to have left them as they were. After any other failure,
 * such as an answer that never came, they may be anonymised.
 */
export const surelyNotDone = (error: unknown) =>
  error instanceof Refused && (error.status === 404 || (error.status === 409 && error.code !== 'already_anonymised'))

/**
 * What a confirmation that ended with `error` leaves to the agent, who was shown `shown` and now `now`: whether they
 * start again from what is to be read (`again`), and the failure to tell them. When what they read is no longer
 * so, that is what they are told, unless the core gave its own reason.
 */
export function afterFailure(error: unknown, shown: Preview, now: Preview): { again: boolean; error: unknown } {
  const changed = JSON.stringify(shown) !== JSON.stringify(now)
  const reason = error instanceof Refused && error.status < 500
  return {
    again: changed || error instanceof Refused,
    error: changed && !reason ? new Refused(409, 'What it concerns has changed.', 'anonymising_changed') : error,
  }
}

/** The part of what it concerns that stays and may say who they are. */
export type ToCheck = Pick<AnonymisingConcerns, 'on_tickets_of_others' | 'titles_that_stay' | 'unclear_on' | 'unclear_elsewhere'>
  /** Of a customer, its tickets that were moved to another. */
  & { moved_to_others?: readonly number[] }

/** What an agent has to check after a confirmation, and whether the core told them that it was theirs that did it. */
export type KeptToCheck = ToCheck & { known: boolean }

export const nothingToCheck = (check: ToCheck) =>
  check.on_tickets_of_others.length + check.titles_that_stay.length + check.unclear_on.length + check.unclear_elsewhere
    + (check.moved_to_others?.length ?? 0) === 0

/*
 * Once it is done the core no longer knows where the person wrote, and nobody can ask it for that part: what is left
 * to check is kept by this tab alone, so that the page still has it after a reload and on the way back from a ticket.
 * It is kept before the core is asked, as it may do it without its answer coming back.
 */
const key = (agent: string, id: string) => `hd.toCheck.${agent}.${id}`

const either = (some: readonly number[], others: readonly number[]) => [...new Set([...some, ...others])].sort((a, b) => a - b)

/** What is to be checked for either of the two: never less than for one of them. */
export const bothToCheck = (one: ToCheck, other: ToCheck): ToCheck => ({
  on_tickets_of_others: either(one.on_tickets_of_others, other.on_tickets_of_others),
  titles_that_stay: either(one.titles_that_stay, other.titles_that_stay),
  unclear_on: either(one.unclear_on, other.unclear_on),
  unclear_elsewhere: Math.max(one.unclear_elsewhere, other.unclear_elsewhere),
  moved_to_others: either(one.moved_to_others ?? [], other.moved_to_others ?? []),
})

/**
 * Keeps what the agent `agent` has to check after anonymising `id`, until the tab is closed, with what was kept
 * before; returns all of it. `known` once the core told them that they did it.
 */
export function keepToCheck(agent: string, id: string, check: ToCheck, known = false): KeptToCheck {
  const before = keptToCheck(agent, id)
  const kept = { ...bothToCheck(before ?? check, check), known: known || before?.known === true }
  try {
    sessionStorage.setItem(key(agent, id), JSON.stringify(kept))
  } catch {
    // Storage refused, as in some private windows: the page has it until it is left.
  }
  return kept
}

/** Forgets what {@link keepToCheck} kept: `id` was not anonymised. */
export function forgetToCheck(agent: string, id: string) {
  try {
    sessionStorage.removeItem(key(agent, id))
  } catch {
    // Storage refused: nothing was kept.
  }
}

/** What {@link keepToCheck} kept in this tab, or null. */
export function keptToCheck(agent: string, id: string): KeptToCheck | null {
  try {
    return JSON.parse(sessionStorage.getItem(key(agent, id)) ?? 'null') as KeptToCheck | null
  } catch {
    return null
  }
}
