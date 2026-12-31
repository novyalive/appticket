// What an agent is told of an e-mail kept without its text, in English and in Italian.
import { describe, expect, it } from 'vitest'
import type { TextNotKept } from './api/client'
import type { Catalog } from './i18n/catalog'
import en from './i18n/locales/en.json'
import italian from './i18n/locales/it.json'
import { createI18n } from './i18n/translate'
import { textNotKeptWords } from './textNotKept'

const english = createI18n({ locale: 'en', catalog: en as Catalog }, () => {})
const inItalian = createI18n({ locale: 'it', catalog: italian as Catalog }, () => {})

const look = 'Look for the original in the mailbox the help desk reads.'
const cerca = 'Cerca l\'originale nella casella di posta che l\'help desk legge.'

describe('an e-mail kept without its text', () => {
  it.each<[TextNotKept, string, string]>([
    [{ why: 'too_large', size: 32_925_286 }, 'was too large to read (31.4 MiB)', 'era troppo grande per essere letto (31,4 MiB)'],
    [{ why: 'too_large', size: 3072 }, 'was too large to read (3 KiB)', 'era troppo grande per essere letto (3 KiB)'],
    [{ why: 'too_large', size: 1_048_575 }, 'was too large to read (1 MiB)', 'era troppo grande per essere letto (1 MiB)'],
    [{ why: 'too_large', size: 900 }, 'was too large to read (900 B)', 'era troppo grande per essere letto (900 B)'],
    [{ why: 'not_given' }, 'could not be read: the mail server did not give it', 'non si è potuto leggere: il server di posta non l\'ha fornito'],
    [{ why: 'unreadable' }, 'could not be read', 'non si è potuto leggere'],
  ])('says why and where to look: %o', (why, inEnglish, translated) => {
    expect(textNotKeptWords(why, english)).toBe(`This message ${inEnglish}. ${look}`)
    expect(textNotKeptWords(why, inItalian)).toBe(`Questo messaggio ${translated}. ${cerca}`)
  })
})
