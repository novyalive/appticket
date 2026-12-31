// Texts that passages were removed from. The core gives them with `[removed]` where each was and says
// where those are, in characters (code points), so that the same word written by someone stays what it
// is; the reader gets the word in their language.

import type { DraftMode } from './api/client'
import { sameText, type DraftValue } from './drafts'

/** How the core writes a mark in the text it gives. */
const written = '[removed]'

/** A text as the core gives it, with the places of its marks. */
export interface MarkedText {
  text: string
  marks: readonly number[]
}

/** The text in pieces, in their order: each mark is a null, and what is between them a string. */
export function piecesOf({ text, marks }: MarkedText): (string | null)[] {
  if (marks.length === 0) return [text]
  const characters = Array.from(text)
  const pieces: (string | null)[] = []
  let next = 0
  for (const mark of marks) {
    if (mark > next) pieces.push(characters.slice(next, mark).join(''))
    pieces.push(null)
    next = mark + written.length
  }
  if (next < characters.length) pieces.push(characters.slice(next).join(''))
  return pieces
}

/** The text for where there are only words, as a field: each mark is `word`. */
export const inWords = (text: MarkedText, word: string): string =>
  piecesOf(text).map((piece) => piece ?? word).join('')

/** The text as a field holds it: a browser ends its lines with a line feed alone. */
export const inField = (text: MarkedText, word: string): string => inWords(text, word).replace(/\r\n?/g, '\n')

/**
 * What was typed at the end of the draft after it was saved as `saved`, when `left` is that draft without
 * a passage or more: `typed` is the whole text. Null when it cannot be told, as when something was typed
 * elsewhere in it, or when `left` is another draft.
 */
export function typedAfter(left: MarkedText, saved: string, typed: string): string | null {
  if (left.marks.length === 0 || !typed.startsWith(saved)) return null
  const pieces = piecesOf(left)
  let at = 0
  // Whether something went since the last piece: a character at least.
  let gap = 0
  for (const [n, piece] of pieces.entries()) {
    if (piece === null) {
      gap += 1
      continue
    }
    const from = gap === 0 ? at : n === pieces.length - 1 ? saved.length - piece.length : saved.indexOf(piece, at + gap)
    if (from < at + gap || !saved.startsWith(piece, from)) return null
    at = from + piece.length
    gap = 0
  }
  if (gap === 0 ? at !== saved.length : at + gap > saved.length) return null
  return typed.slice(saved.length)
}

export interface AfterRemoval {
  /**
   * What became of the composer's text: `kept` as it was, `without` the passage and whole for the rest, or
   * the draft read again (`replaced`), which may miss what was typed last.
   */
  became: 'kept' | 'without' | 'replaced'
  /** The draft the core has, as the composer shows it. */
  draft: DraftValue
  /** What the composer shows from now on. */
  shown: DraftValue
  /** Whether something typed was not saved: it is in `shown`, or was lost when the draft replaced it. */
  unsaved: boolean
}

/**
 * What the composer shows once a passage was removed from the ticket: `read` is the draft the core has now,
 * null without one, `saved` what this page knew it had before, and `typed` the text there is.
 */
export function afterRemoval(
  read: (MarkedText & { mode: DraftMode }) | null, saved: DraftValue | null, typed: DraftValue | null, word: string,
): AfterRemoval {
  const draft: DraftValue = { mode: read?.mode ?? 'reply', body: read ? inWords(read, word) : '' }
  const unsaved = typed !== null && !sameText(typed, saved)
  if (typed?.body.trim() && (!read || sameText(saved, draft))) return { became: 'kept', draft, shown: typed, unsaved }
  const after = read && saved && typed && typedAfter(read, saved.body, typed.body)
  if (typeof after !== 'string') return { became: 'replaced', draft, shown: draft, unsaved }
  return { became: 'without', draft, shown: { ...draft, body: draft.body + after }, unsaved }
}

export interface SelectedPassage {
  /** As the core wants it: where it starts in the text it gave, and what it has from there. */
  start: number
  passage: string
  /** As the agent reads it. */
  words: string
}

/**
 * The passage between `from` and `to` in the field that holds {@link inField}, as the field counts, in
 * UTF-16 units. A character or a mark selected in part is taken whole, and the spaces at both ends are
 * left: a double click takes the one after the word. Null when there is nothing to remove in it.
 */
export function passageBetween(text: MarkedText, word: string, from: number, to: number): SelectedPassage | null {
  if (from >= to) return null
  const marks = new Set(text.marks)
  const characters = Array.from(text.text)
  /** What the selection takes: each character, or mark, with its place in the core's text. */
  const taken: { at: number; core: string; shown: string; mark: boolean }[] = []
  let shownAt = 0
  for (let at = 0; at < characters.length;) {
    const mark = marks.has(at)
    const core = mark ? written : characters[at] === '\r' && characters[at + 1] === '\n' ? '\r\n' : characters[at]
    const shown = mark ? word : core.replace(/\r\n?/, '\n')
    if (shownAt < to && shownAt + shown.length > from) taken.push({ at, core, shown, mark })
    shownAt += shown.length
    at += Array.from(core).length
  }
  const isWord = ({ shown }: { shown: string }) => shown.trim() !== ''
  const passage = taken.slice(taken.findIndex(isWord), taken.findLastIndex(isWord) + 1)
  if (!passage.some((one) => isWord(one) && !one.mark)) return null
  return {
    start: passage[0].at,
    passage: passage.map(({ core }) => core).join(''),
    words: passage.map(({ shown }) => shown).join(''),
  }
}
