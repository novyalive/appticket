// The keys pressed alone: which letter a press is, if any.
import { describe, expect, it } from 'vitest'
import { isKeyAlone, keysAlone, shortcutOf, shortcuts } from './shortcuts'

const press = (key: string, more: Partial<Parameters<typeof shortcutOf>[0]> = {}) => ({
  key, ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, repeat: false, isComposing: false,
  defaultPrevented: false, ...more,
})

describe('a key pressed alone', () => {
  it.each(['j', 'k', 'r', 'n'])('%s is a shortcut, also with the capitals locked', (key) => {
    expect(shortcutOf(press(key), true)).toBe(key)
    expect(shortcutOf(press(key.toUpperCase()), true)).toBe(key)
  })

  it('? is one, with Shift or without, as the keyboard has it', () => {
    expect(shortcutOf(press('?', { shiftKey: true }), true)).toBe('?')
    expect(shortcutOf(press('?'), true)).toBe('?')
  })

  it.each(['a', 'Enter', 'ArrowDown', '/', ' '])('%j is none', (key) => {
    expect(shortcutOf(press(key), true)).toBeNull()
  })

  it.each([
    ['Ctrl', { ctrlKey: true }],
    ['Command', { metaKey: true }],
    ['Alt', { altKey: true }],
    ['Shift', { shiftKey: true }],
  ])('a letter with %s is the browser’s', (_, held) => {
    for (const key of ['j', 'k', 'r', 'n']) expect(shortcutOf(press(key, held), true)).toBeNull()
  })

  it('nor is ? with Ctrl, a key held down, a word being composed or a key already answered', () => {
    expect(shortcutOf(press('?', { ctrlKey: true, shiftKey: true }), true)).toBeNull()
    expect(shortcutOf(press('j', { repeat: true }), true)).toBeNull()
    expect(shortcutOf(press('n', { isComposing: true }), true)).toBeNull()
    expect(shortcutOf(press('r', { defaultPrevented: true }), true)).toBeNull()
  })

  it('none is one for an agent who switched them off', () => {
    for (const key of Object.keys(keysAlone)) {
      expect(shortcutOf(press(key), false)).toBeNull()
      expect(shortcutOf(press(key, { shiftKey: true }), false)).toBeNull()
    }
  })
})

it('every key pressed alone is in the list of the shortcuts', () => {
  const listed = shortcuts().flatMap(({ list }) => list.flatMap(({ keys }) => [...keys]))
  for (const name of Object.values(keysAlone)) expect(listed).toContain(name)
})

it('the list tells the shortcuts that are a key pressed alone from the others', () => {
  const alone = shortcuts().flatMap(({ list }) => list.filter(isKeyAlone).map(({ does }) => does))
  expect(alone).toEqual(['find.shortcuts', 'shortcuts.next', 'shortcuts.previous', 'shortcuts.reply', 'shortcuts.note'])
})
