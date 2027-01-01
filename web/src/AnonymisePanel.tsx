// The panel that anonymises someone for good (.anonymise-panel in index.css), for those who manage personal
// data: what goes, what stays and is to be checked, and their name to type, as it cannot be undone. Who they
// are, a requester or a customer, and how the core is asked, is given by the card it opens from.
import { useEffect, useId, useRef, useState, type ReactNode, type RefObject } from 'react'
import { afterFailure, doneSince, isTheName, nothingToCheck, type Preview, type ToCheck } from './anonymising'
import { anonymisingWords, type Whose } from './anonymisingWords'
import { Unauthorized, type AnonymisingConcerns } from './api/client'
import { Dialog } from './Dialog'
import { useI18n } from './i18n/context'
import { ticketHref } from './route'

export function AnonymisePanel<P extends Preview>({ whose, preview, ready, confirmed, toCheck, goes, namesThatStay, missing, onConfirm, onRead, fallback, onClosed, onSignedOut }: {
  whose: Whose
  /** What it concerns, as last read; once it is done or under way, whoever did it, the panel says so. */
  preview: P
  /** Whether nothing is missing for it to be done. */
  ready: boolean
  /** Whether `onConfirm` did it. */
  confirmed: boolean
  /** What the agent has to check once it is done, or null when they confirmed nothing. */
  toCheck: ToCheck | null
  /** What goes of who they are, as items of a list. */
  goes: ReactNode
  /** What stays with a name that may say whose it was, as items of a list; nothing when there is none. */
  namesThatStay?: ReactNode
  /** Why it cannot be done as they are now. */
  missing: ReactNode
  /** Asks the core to do it, for what the agent saw. */
  onConfirm: (name: string, seen: P['concerns']) => Promise<void>
  /** Reads `preview` again, and returns it, or as it was when it cannot be read. */
  onRead: () => Promise<P>
  /** What takes the keyboard back when it closes, if what opened it is gone. */
  fallback: RefObject<HTMLElement | null>
  onClosed: () => void
  onSignedOut: () => void
}) {
  const { t, rich, errorText } = useI18n()
  const id = useId()
  const [typed, setTyped] = useState('')
  const [wrongName, setWrongName] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const start = useRef<HTMLHeadingElement>(null)
  const field = useRef<HTMLInputElement>(null)
  const { name, concerns } = preview
  const words = anonymisingWords[whose]
  const done = confirmed || doneSince(preview) !== null

  // It starts at what is to be read, and again once it is done.
  useEffect(() => { start.current?.focus() }, [done])

  function close() {
    if (busy) return false
    onClosed()
    return true
  }

  async function confirm() {
    if (busy) return
    setError(null)
    setWrongName(!isTheName(typed, name))
    if (!isTheName(typed, name)) {
      field.current?.focus()
      return
    }
    setBusy(true)
    try {
      await onConfirm(typed, concerns)
    } catch (e) {
      if (e instanceof Unauthorized) return onSignedOut()
      // Something is not as it was, or the answer was lost and it may be done: it is read again.
      const after = afterFailure(e, preview, await onRead())
      setError(after.error)
      if (after.again) {
        // And confirmed again from the start.
        setTyped('')
        start.current?.focus()
      } else field.current?.focus()
    } finally {
      setBusy(false)
    }
  }

  const title = done ? t(words.done) : t('anonymising.title', { name })
  return (
    <Dialog label={title} className="ticket-panel anonymise-panel" onClose={close} fallback={fallback}>
      <header>
        <h2 ref={start} tabIndex={-1}>{title}</h2>
        <button type="button" className="quiet" aria-label={t('action.close')} title={t('action.close')} disabled={busy} onClick={close}>
          <span aria-hidden="true">×</span>
        </button>
      </header>
      {done ? (
        <>
          <div className="fields">
            <p>{t(words.gone)}</p>
            <LeftToCheck whose={whose} check={toCheck} already={!confirmed} />
          </div>
          <footer>
            <button type="button" className="primary" onClick={close}>{t('action.close')}</button>
          </footer>
        </>
      ) : (
        <form onSubmit={(e) => { e.preventDefault(); void confirm() }}>
          <div className="fields">
            {ready ? <>
              <Goes whose={whose} who={goes} concerns={concerns} />
              {(namesThatStay || !nothingToCheck(concerns)) && (
                <section aria-labelledby={`${id}-stays`}>
                  <h3 id={`${id}-stays`}>{t(words.stays)}</h3>
                  <Stays whose={whose} check={concerns} namesThatStay={namesThatStay} />
                </section>
              )}
              <div className="warning" id={`${id}-warning`}>
                <p><strong>{t('anonymising.forGood')}</strong> {t(words.nobody)}</p>
                <p>{t('anonymising.elsewhere')}</p>
              </div>
              <div>
                <label htmlFor={`${id}-name`}><span>{rich(words.type, { shown: name, name: (inner) => <strong>{inner}</strong> })}</span></label>
                <input ref={field} id={`${id}-name`} value={typed} autoComplete="off" autoCapitalize="off" spellCheck={false}
                  aria-invalid={wrongName || undefined} aria-describedby={`${id}-warning${wrongName ? ` ${id}-wrong` : ''}`}
                  onChange={(e) => { setTyped(e.target.value); setWrongName(false) }} />
                {wrongName && <p className="error" id={`${id}-wrong`} role="alert">{t('anonymising.wrongName')}</p>}
              </div>
            </> : missing}
          </div>
          <footer>
            {error !== null && <p className="error" role="alert">{errorText(error)}</p>}
            <button type="button" className="quiet" disabled={busy} onClick={close}>{t('action.cancel')}</button>
            {/* Not the form's own, which is drawn as what is expected to be done. */}
            {ready && <button type="button" className="danger" disabled={busy} onClick={() => void confirm()}>{t('anonymising.confirm')}</button>}
          </footer>
        </form>
      )}
    </Dialog>
  )
}

function Goes({ whose, who, concerns }: { whose: Whose; who: ReactNode; concerns: AnonymisingConcerns }) {
  const { t } = useI18n()
  const words = anonymisingWords[whose]
  const id = useId()
  return (
    <section aria-labelledby={id}>
      <h3 id={id}>{t('anonymising.goes')}</h3>
      <ul>
        {who}
        {concerns.tickets > 0 && <li>{t(words.tickets, { count: concerns.tickets })}</li>}
        {concerns.messages > 0 && <li>{t(words.messages, { count: concerns.messages })}</li>}
        {concerns.notes > 0 && <li>{t(words.notes, { count: concerns.notes })}</li>}
        {concerns.waiting_in_the_inbox > 0 && <li>{t('anonymising.waiting', { count: concerns.waiting_in_the_inbox })}</li>}
        {concerns.not_sent > 0 && <li>{t('anonymising.notSent', { count: concerns.not_sent })}</li>}
      </ul>
    </section>
  )
}

/** What stays and may say who they are, with the tickets where it is. */
function Stays({ whose, check, namesThatStay }: { whose: Whose; check: ToCheck; namesThatStay?: ReactNode }) {
  const { t } = useI18n()
  const words = anonymisingWords[whose]
  const { on_tickets_of_others: others, titles_that_stay: titles, unclear_on: unclear, unclear_elsewhere: elsewhere, moved_to_others: moved = [] } = check
  return (
    <ul>
      {namesThatStay}
      {moved.length > 0 && <li>{t('anonymising.customerMoved', { count: moved.length })} <TicketNumbers numbers={moved} /></li>}
      {others.length > 0 && <li>{t(words.onOthers, { count: others.length })} <TicketNumbers numbers={others} /></li>}
      {titles.length > 0 && <li>{t(words.titles, { count: titles.length })} <TicketNumbers numbers={titles} /></li>}
      {unclear.length > 0 && <li>{t(words.unclear, { count: unclear.length })} <TicketNumbers numbers={unclear} /></li>}
      {elsewhere > 0 && <li>{t(words.unclearElsewhere, { count: elsewhere })}</li>}
    </ul>
  )
}

/**
 * Once it is done: what the agent still has to check, which no page can tell later. `already` when it was found
 * done, and perhaps by somebody else, who may have been shown more than `check`.
 */
export function LeftToCheck({ whose, check, already }: { whose: Whose; check: ToCheck | null; already: boolean }) {
  const { t } = useI18n()
  const nothing = !check || nothingToCheck(check)
  if (nothing) return <p>{t(already ? 'anonymising.already' : 'anonymising.nothingToCheck')}</p>
  return (
    <>
      {already && <p>{t('anonymising.already')}</p>}
      <p>{t(anonymisingWords[whose].toCheck)}</p>
      <Stays whose={whose} check={check} />
      <p className="hint">{t(anonymisingWords[whose].keptHere)}</p>
    </>
  )
}

/** Tickets by number, each to open. */
export function TicketNumbers({ numbers }: { numbers: readonly number[] }) {
  return numbers.map((number, i) => <span key={number}>{i > 0 && ', '}<a href={ticketHref(number)}>#{number}</a></span>)
}
