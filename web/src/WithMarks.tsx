// A text of a message or a note, with a mark where each removed passage was (.removed-passage in index.css).
import { Fragment } from 'react'
import { useI18n } from './i18n/context'
import { piecesOf } from './removedPassages'

export function WithMarks({ text, marks }: { text: string; marks: readonly number[] }) {
  const { t } = useI18n()
  return piecesOf({ text, marks }).map((piece, i) => piece === null
    // Drawn apart from the same word written by someone, and saying so to who points at it.
    ? <span key={i} className="removed-passage" title={t('removedPassage.what')}>{t('removedPassage.mark')}</span>
    : <Fragment key={i}>{piece}</Fragment>)
}
