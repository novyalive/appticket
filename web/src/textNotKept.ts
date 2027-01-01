// Why the text of a received e-mail is not there, in words, and where its original is.
import type { TextNotKept } from './api/client'
import { formattingLocale } from './i18n/locale'
import type { I18n } from './i18n/translate'
import { binaryNames, scaled } from './liveFormat'

export function textNotKeptWords(why: TextNotKept, { t, locale }: Pick<I18n, 't' | 'locale'>): string {
  if (why.why === 'too_large') {
    const numbers = new Intl.NumberFormat(formattingLocale(locale), { maximumFractionDigits: 2 })
    return t('entry.textNotKept.tooLarge', { size: scaled(why.size, 1024, binaryNames, numbers) })
  }
  return t(why.why === 'not_given' ? 'entry.textNotKept.notGiven' : 'entry.textNotKept.unreadable')
}
