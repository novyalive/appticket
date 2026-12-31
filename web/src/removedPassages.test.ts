import { describe, expect, it } from 'vitest'
import { inField, inWords, passageBetween, piecesOf, type MarkedText } from './removedPassages'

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
