// The panel that removes a passage from a message or a note (.remove-passage in index.css), for those who
// manage personal data: the passage is selected, by keys as by pointer, then read again and confirmed,
// as it cannot be undone.
import { useEffect, useId, useRef, useState, type RefObject } from 'react'
import { Refused, removePassage, Unauthorized, type RemovedPassage, type TimelineEntry } from './api/client'
import { Dialog } from './Dialog'
import { useI18n } from './i18n/context'
import { inField, passageBetween, type SelectedPassage } from './removedPassages'
import { ticketHref } from './route'

/** What a passage can be removed from: an announcement stays as it was sent. */
export type Removable = Extract<TimelineEntry, { kind: 'message' | 'note' }>

export function RemovePassage({ number, entry, from, fallback, onBefore, onRemoved, onFailed, onClosed, onSignedOut }: {
  number: number
  entry: Removable
  /** The message or the note in words: whose it is. */
  from: string
  /** What takes the keyboard back when it closes, if what opened it is gone. */
  fallback: RefObject<HTMLElement | null>
  /** Called before the passage goes: resolves once the agent's own draft is saved, and is held. */
  onBefore: () => Promise<unknown>
  /** It went: reads the ticket and the draft again. */
  onRemoved: () => void
  /** Nothing changed; whether the text was no longer the one on the page. */
  onFailed: (changed: boolean) => void
  onClosed: () => void
  onSignedOut: () => void
}) {
  const { t, rich, errorText } = useI18n()
  const id = useId()
  const word = t('removedPassage.mark')
  // The text as it was when the panel opened: a reading of the ticket under it moves no selection.
  const [text] = useState({
    text: entry.kind === 'note' ? entry.body : entry.body_text, marks: entry.removed_passages,
  })
  const [selected, setSelected] = useState<SelectedPassage | null>(null)
  const [step, setStep] = useState<'select' | 'confirm' | 'done'>('select')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [stillIn, setStillIn] = useState<RemovedPassage['still_in']>([])
  const field = useRef<HTMLTextAreaElement>(null)
  /** What each step starts with: it takes the keyboard, and is read. */
  const start = useRef<HTMLHeadingElement>(null)
  const range = useRef<[number, number]>([0, 0])

  // The field takes keys as any other, so that it has a caret and Shift with the arrows selects, which a
  // read-only one does not show; whatever would change its text is held back. What is selected is read
  // from the browser's own events, as a selection also changes by touch, or by a pointer let go elsewhere.
  useEffect(() => {
    const area = field.current
    if (!area) return
    const held = (e: Event) => e.preventDefault()
    const select = () => {
      range.current = [area.selectionStart, area.selectionEnd]
      setSelected(passageBetween(text, word, area.selectionStart, area.selectionEnd))
    }
    const selecting = ['select', 'selectionchange', 'keyup']
    area.addEventListener('beforeinput', held)
    area.addEventListener('drop', held)
    selecting.forEach((event) => area.addEventListener(event, select))
    // A drag that ends outside the field, and browsers that say it of the page alone.
    document.addEventListener('pointerup', select)
    document.addEventListener('selectionchange', select)
    return () => {
      area.removeEventListener('beforeinput', held)
      area.removeEventListener('drop', held)
      selecting.forEach((event) => area.removeEventListener(event, select))
      document.removeEventListener('pointerup', select)
      document.removeEventListener('selectionchange', select)
    }
  }, [step, text, word])

  // Each step has other controls: the keyboard goes to where it starts. Back at the text, what was
  // selected still is.
  useEffect(() => {
    if (step === 'select') {
      field.current?.focus()
      field.current?.setSelectionRange(...range.current)
    } else start.current?.focus()
  }, [step])

  function close() {
    if (busy) return false
    onClosed()
    return true
  }

  async function remove() {
    if (!selected || busy) return
    setBusy(true)
    setError(null)
    try {
      await onBefore()
      const { still_in } = await removePassage(number, entry, selected.start, selected.passage)
      setStillIn(still_in)
      setStep('done')
      onRemoved()
    } catch (e) {
      const changed = e instanceof Refused && e.code === 'passage_changed'
      onFailed(changed)
      if (e instanceof Unauthorized) onSignedOut()
      else setError(e)
    } finally {
      setBusy(false)
    }
  }

  const title = t(step === 'confirm' ? 'removedPassage.confirm' : step === 'done' ? 'removedPassage.done' : 'removedPassage.title')
  return (
    <Dialog label={title} className="ticket-panel remove-passage" onClose={close} fallback={fallback}>
      <header>
        <h2 ref={start} tabIndex={-1}>{title}</h2>
        <button type="button" className="quiet" aria-label={t('action.close')} title={t('action.close')} disabled={busy} onClick={close}>
          <span aria-hidden="true">×</span>
        </button>
      </header>
      {step === 'select' && (
        <>
          <div className="fields">
            <label htmlFor={`${id}-text`}>{from}</label>
            <textarea ref={field} id={`${id}-text`} rows={10} value={inField(text, word)} inputMode="none" spellCheck={false}
              aria-readonly="true" aria-describedby={`${id}-how`} onChange={() => {}} />
            <p className="hint" id={`${id}-how`}>{t('removedPassage.how')}</p>
            <div className="selected-passage" id={`${id}-selected`}>
              {selected ? <><span className="muted">{t('removedPassage.selected')}</span> <q>{selected.words}</q></>
                : <span className="muted">{t('removedPassage.nothingSelected')}</span>}
            </div>
          </div>
          <footer>
            <button type="button" className="quiet" onClick={close}>{t('action.cancel')}</button>
            <button type="button" className="primary" disabled={!selected} aria-describedby={`${id}-selected`}
              onClick={() => setStep('confirm')}>{t('removedPassage.goOn')}</button>
          </footer>
        </>
      )}
      {step === 'confirm' && selected && (
        <>
          <div className="fields">
            <p>{t('removedPassage.goes')}</p>
            <blockquote id={`${id}-goes`}>{selected.words}</blockquote>
            <div className="warning" id={`${id}-warning`}>
              <p><strong>{t('removedPassage.forGood')}</strong> {t('removedPassage.everyone', { mark: word })}</p>
              <p>{t('removedPassage.quotedToo')}</p>
              <p>{t('removedPassage.originalToo')}</p>
              <p>{t('removedPassage.sentStays')}</p>
            </div>
            {error !== null && <p className="error" role="alert">{errorText(error)}</p>}
          </div>
          <footer>
            <button type="button" className="quiet" disabled={busy} onClick={() => { setError(null); setStep('select') }}>
              {t('removedPassage.back')}
            </button>
            <button type="button" className="danger" disabled={busy} aria-describedby={`${id}-goes ${id}-warning`} onClick={() => void remove()}>{t('removedPassage.remove')}</button>
          </footer>
        </>
      )}
      {step === 'done' && (
        <>
          <div className="fields">
            <p>{t('removedPassage.gone', { mark: word })}</p>
            {stillIn.length > 0 && (
              <div className="warning" id={`${id}-still-in`}>
                <p>{t('removedPassage.stillIn')}</p>
                <ul>
                  {stillIn.map(({ ticket_number, place, count }) => (
                    <li key={`${ticket_number}-${place}`}>
                      {rich(`removedPassage.place.${place}`, {
                        count, number: String(ticket_number ?? ''),
                        link: (inner) => (ticket_number == null || ticket_number === number ? inner : <a href={ticketHref(ticket_number)}>{inner}</a>),
                      })}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
          <footer>
            <button type="button" className="primary" aria-describedby={stillIn.length > 0 ? `${id}-still-in` : undefined}
              onClick={close}>{t('action.close')}</button>
          </footer>
        </>
      )}
    </Dialog>
  )
}
