// Why the text of a received e-mail is not there, in words, and where its original is.
import type { TextNotKept } from './api/client'
import type { I18n } from './i18n/translate'

const KIB = 1024
const MIB = 1024 * KIB

export function textNotKeptWords(why: TextNotKept, { t, formatNumber }: Pick<I18n, 't' | 'formatNumber'>): string {
  if (why.why === 'too_large') return t('entry.textNotKept.tooLarge', { size: sizeWords(why.size, formatNumber) })
  return t(why.why === 'not_given' ? 'entry.textNotKept.notGiven' : 'entry.textNotKept.unreadable')
}

/** A size as a person reads it, as the core writes it for scripts: "31.4 MiB". */
function sizeWords(bytes: number, formatNumber: (value: number) => string): string {
  const [unit, name] = bytes >= MIB ? [MIB, 'MiB'] : bytes >= KIB ? [KIB, 'KiB'] : [1, 'B']
  return `${formatNumber(Math.round((bytes / unit) * 10) / 10)} ${name}`
}
