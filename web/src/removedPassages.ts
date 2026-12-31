// Texts that passages were removed from. The core gives them with `[removed]` where each was and says
// where those are, in characters (code points), so that the same word written by someone stays what it
// is; the reader gets the word in their language.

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
