import { describe, expect, it } from 'vitest'
import type { DraftValue } from './drafts'
import { afterRemoval, inField, inWords, passageBetween, piecesOf, typedAfter, type MarkedText } from './removedPassages'

const plain = (text: string): MarkedText => ({ text, marks: [] })
const word = '[rimosso]'

/** What selecting `words`, there where they are first, asks the core to remove. */
function selecting(text: MarkedText, words: string) {
  const at = inField(text, word).indexOf(words)
  expect(at, words).toBeGreaterThanOrEqual(0)
  return passageBetween(text, word, at, at + words.length)
}

describe('a text with marks', () => {
  it('says each in the reader\'s language, and leaves the same word written by someone', () => {
    const text = { text: '🧑‍🔧 [removed] and [removed].', marks: [18] }
    expect(piecesOf(text)).toEqual(['🧑‍🔧 [removed] and ', null, '.'])
    expect(inWords(text, word)).toBe('🧑‍🔧 [removed] and [rimosso].')
  })

  it('has marks at its ends and one after the other', () => {
    expect(piecesOf({ text: '[removed][removed]a[removed]', marks: [0, 9, 19] })).toEqual([null, null, 'a', null])
    expect(piecesOf(plain('a'))).toEqual(['a'])
  })
})

describe('the passage selected in the field', () => {
  it('is counted in characters, whatever their size', () => {
    expect(selecting(plain('🧑‍🔧 è 😀 caffè☕!'), 'caffè☕')).toEqual({ start: 8, passage: 'caffè☕', words: 'caffè☕' })
  })

  it('takes whole a character selected in part', () => {
    expect(passageBetween(plain('a😀b'), word, 2, 3)).toEqual({ start: 1, passage: '😀', words: '😀' })
  })

  it('has the ends of lines as the core has them', () => {
    const text = plain('one\r\ntwo\r\nthree\rfour')
    expect(selecting(text, 'two\nthree')).toEqual({ start: 5, passage: 'two\r\nthree', words: 'two\nthree' })
    expect(selecting(text, 'four')).toEqual({ start: 16, passage: 'four', words: 'four' })
  })

  it('leaves the spaces at both ends', () => {
    expect(selecting(plain('the pin is 1234 \n ok'), ' 1234 \n ')).toEqual({ start: 11, passage: '1234', words: '1234' })
  })

  it('takes whole a mark selected in part, as the core writes it', () => {
    const text = { text: 'a [removed] b [removed]', marks: [2] }
    expect(inField(text, word)).toBe('a [rimosso] b [removed]')
    expect(passageBetween(text, word, 6, 13)).toEqual({ start: 2, passage: '[removed] b', words: '[rimosso] b' })
    expect(selecting(text, '[removed]')).toEqual({ start: 14, passage: '[removed]', words: '[removed]' })
  })

  it('is none without words in it', () => {
    const text = { text: 'a [removed] b', marks: [2] }
    expect(passageBetween(text, word, 1, 12)).toBeNull()
    expect(passageBetween(text, word, 3, 3)).toBeNull()
    expect(passageBetween(plain(''), word, 0, 0)).toBeNull()
  })
})

describe('what was typed after the text a passage was then removed from', () => {
  const left: MarkedText = { text: 'Is [removed] right? [removed]', marks: [3, 20] }

  it('is what comes after it', () => {
    expect(typedAfter(left, 'Is pw-31 right? pw-31', 'Is pw-31 right? pw-31 Tell me')).toBe(' Tell me')
    expect(typedAfter(left, 'Is pw-31 right? pw-31', 'Is pw-31 right? pw-31')).toBe('')
    expect(typedAfter({ text: 'Is [removed]!', marks: [3] }, 'Is a!!', 'Is a!! b')).toBe(' b')
  })

  it('is not known when it was typed elsewhere, or when the draft is another one', () => {
    const saved = 'Is pw-31 right? pw-31'
    expect(typedAfter(left, saved, 'So: Is pw-31 right? pw-31')).toBeNull()
    expect(typedAfter(left, 'Is it wrong? pw-31', 'Is it wrong? pw-31 now')).toBeNull()
    expect(typedAfter({ text: 'From the phone', marks: [] }, saved, `${saved} now`)).toBeNull()
    expect(typedAfter({ text: 'ab[removed]ba', marks: [2] }, 'aba', 'abac')).toBeNull()
  })
})

describe('the text of the composer once a passage was removed', () => {
  const reply = (body: string): DraftValue => ({ mode: 'reply', body })
  const left = { text: 'Is [removed] yours?', marks: [3] }
  const after = (saved: DraftValue | null, shown: DraftValue | null, read = left as MarkedText | null) =>
    afterRemoval(read && { mode: 'reply', ...read }, saved, shown, '[rimosso]')

  it('is the draft without the passage, with what was typed after it was saved', () => {
    expect(after(reply('Is pw-31 yours?'), reply('Is pw-31 yours?'))).toEqual(
      { became: 'without', draft: reply('Is [rimosso] yours?'), shown: reply('Is [rimosso] yours?'), unsaved: false })
    expect(after(reply('Is pw-31 yours?'), reply('Is pw-31 yours? Bo'))).toEqual(
      { became: 'without', draft: reply('Is [rimosso] yours?'), shown: reply('Is [rimosso] yours? Bo'), unsaved: true })
  })

  it('stays when the draft is as it was saved, or there is none', () => {
    const plain = { text: 'Hello', marks: [] }
    expect(after(reply('Hello'), reply('Hello'), plain)).toMatchObject({ became: 'kept', unsaved: false })
    expect(after(reply('Hello'), reply('Hello Ada'), plain)).toEqual(
      { became: 'kept', draft: reply('Hello'), shown: reply('Hello Ada'), unsaved: true })
    expect(after(null, reply('Hello'), null)).toMatchObject({ became: 'kept', shown: reply('Hello'), unsaved: true })
  })

  it('says when the draft took the place of something that was not saved', () => {
    const replaced = { became: 'replaced', shown: reply('Is [rimosso] yours?') }
    // Typed inside the text, and not saved.
    expect(after(reply('Is pw-31 yours?'), reply('Is it pw-31 yours?'))).toMatchObject({ ...replaced, unsaved: true })
    // Nothing was typed since: the draft was changed on another device.
    expect(after(reply('Hello'), reply('Hello'))).toMatchObject({ ...replaced, unsaved: false })
    expect(after(null, null)).toMatchObject({ ...replaced, unsaved: false })
    expect(after(null, null, null)).toMatchObject({ became: 'replaced', shown: reply(''), unsaved: false })
  })
})
