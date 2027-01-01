// What the panel that anonymises someone (AnonymisePanel.tsx) and the page after it need to know of what it
// concerns (docs/domain-rules.md, "Anonymising").
import type { AnonymisingConcerns, AnonymisingPreview } from './api/client'

/** Whether `typed` is the name shown to be typed: as the core takes it, but for spaces at the ends or doubled. */
export const isTheName = (typed: string, name: string) => typed.trim().split(/\s+/).join(' ') === name

/** Whether nothing is missing for it to be done. */
export const canBeAnonymised = ({ departed_at, not_closed }: AnonymisingPreview) => departed_at !== null && not_closed.length === 0

/** The part of what it concerns that stays and may say who they are. */
export type ToCheck = Pick<AnonymisingConcerns, 'on_tickets_of_others' | 'titles_that_stay' | 'unclear_on' | 'unclear_elsewhere'>

export const nothingToCheck = (check: ToCheck) =>
  check.on_tickets_of_others.length + check.titles_that_stay.length + check.unclear_on.length + check.unclear_elsewhere === 0

/*
 * Once it is done the core no longer knows where the person wrote, and nobody can ask it: what is left to check
 * is kept by this tab alone, so that the page still has it after a reload and on the way back from a ticket.
 */
const key = (agent: string, id: string) => `hd.toCheck.${agent}.${id}`

/** Keeps what the agent `agent` has to check after anonymising `id`, until the tab is closed. */
export function keepToCheck(agent: string, id: string, check: ToCheck) {
  const { on_tickets_of_others, titles_that_stay, unclear_on, unclear_elsewhere } = check
  const kept: ToCheck = { on_tickets_of_others, titles_that_stay, unclear_on, unclear_elsewhere }
  try {
    sessionStorage.setItem(key(agent, id), JSON.stringify(kept))
  } catch {
    // Storage refused, as in some private windows: the page has it until it is left.
  }
}

/** What {@link keepToCheck} kept in this tab, or null. */
export function keptToCheck(agent: string, id: string): ToCheck | null {
  try {
    return JSON.parse(sessionStorage.getItem(key(agent, id)) ?? 'null') as ToCheck | null
  } catch {
    return null
  }
}
