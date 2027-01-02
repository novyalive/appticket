import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from 'react'
import {
  attachInboxMessage,
  countInboxFrom,
  discardAllFrom,
  discardInboxMessage,
  getInboxMessage,
  listCustomers,
  listInboxPage,
  openTicketFromInbox,
  Refused,
  Unauthorized,
  type CustomerEntry,
  type InboxMessage,
  type OwnRefresh,
  type WholeInboxMessage,
} from './api/client'
import { Card } from './Card'
import { DepartedMarker } from './DepartedMarker'
import { FollowedTicket } from './FollowedTicket'
import { useI18n } from './i18n/context'
import { InboxTimeLimitLine, TimeLimitTag } from './InboxTimeLimit'
import { ShortInstant } from './Instant'
import { PageHead } from './PageHead'
import { Problem } from './Problem'
import { InboxProposal, type TriageDone } from './Proposals'
import { defaultFilters, go, inboxHref, inboxOfHref, isAddress, ticketHref, ticketsHref } from './route'
import { useSession } from './session'
import { Tag } from './Tag'
import { textNotKeptWords } from './textNotKept'
import { useAction, useLoad } from './useAction'
import { usePoll } from './usePoll'
import { WaitingButton } from './WaitingButton'
import { WithMarks } from './WithMarks'

interface Props {
  /** Whose messages alone, a whole address or a whole domain; '' for all. */
  sender: string
  /** How many messages wait in the inbox in all, whatever the search; null while not known. */
  waiting: number | null
  /** Called after an action, so that what the bar counts follows it. */
  onChanged: () => void
  onSignedOut: () => void
}

/** What an action did; put into words when shown, so that it follows the language. */
type Done =
  | { kind: 'opened'; ticket: number; subject: string }
  | { kind: 'attached'; ticket: number }
  | { kind: 'discarded'; sender: string }
  /** Of the `shown` messages that were to be discarded, `discarded` were; not `finished` when it stopped halfway. */
  | { kind: 'allDiscarded'; sender: string; discarded: number; shown: number; finished: boolean }

/** How many messages are read at a time as the agent goes on. */
const pageSize = 30
/** The most the core gives in a page. */
const largestPage = 200

/** The messages from the first page on, until at least `depth` are read or there are no more. */
async function readTo(sender: string, depth: number, ownRefresh: OwnRefresh) {
  const messages: InboxMessage[] = []
  let next: string | null = null
  do {
    const page = await listInboxPage(sender, Math.min(largestPage, depth - messages.length), next, ownRefresh)
    messages.push(...page.messages)
    next = page.next
  } while (next !== null && messages.length < depth)
  return { messages, next }
}

export function Inbox({ sender, waiting, onChanged, onSignedOut }: Props) {
  const { t } = useI18n()
  // An empty inbox has nothing to search, but a search that was there stays, with the keyboard in it.
  const [searchable, setSearchable] = useState(false)
  if (!searchable && (waiting || sender)) setSearchable(true)
  return (
    <div className="page inbox-page">
      <PageHead title={t('desk.inbox')} line={Boolean(waiting) && t('inbox.count', { count: waiting ?? 0 })} />
      {searchable && <Search sender={sender} />}
      {/* Another search starts again from its first page, with nothing said of the one before. */}
      <Messages key={sender} sender={sender} onChanged={onChanged} onSignedOut={onSignedOut} />
    </div>
  )
}

/** The search by sender, which the address keeps: asked for once it is typed whole, as half an address finds nobody. */
function Search({ sender }: { sender: string }) {
  const { t } = useI18n()
  const [text, setText] = useState(sender)
  const [shown, setShown] = useState(sender)
  const form = useRef<HTMLFormElement>(null)
  const field = useRef<HTMLInputElement>(null)
  // A sender's link goes with the message it was on, and the keyboard with it: it goes on from the search that it
  // started. The form takes it, not the field, which would open the keyboard of a phone over the messages.
  const searched = useRef(sender)
  useEffect(() => {
    if (searched.current === sender) return
    searched.current = sender
    if (document.activeElement === document.body) form.current?.focus()
  }, [sender])
  if (sender !== shown) {
    // The address changed from elsewhere (a sender's link, the back button): show what it asks for.
    setShown(sender)
    setText(sender)
  }
  return (
    <form className="filter-row" role="search" aria-label={t('inbox.search')} ref={form} tabIndex={-1}
      onSubmit={(e) => {
        e.preventDefault()
        go(inboxOfHref(text.trim()))
      }}>
      <input type="search" aria-label={t('inbox.searchLabel')} placeholder={t('inbox.searchLabel')} value={text} ref={field}
        autoComplete="off" autoCapitalize="none" spellCheck={false} onChange={(e) => setText(e.target.value)} />
      <button type="submit">{t('inbox.searchSubmit')}</button>
      {sender && (
        <button type="button" className="quiet" onClick={() => {
          go(inboxHref)
          // The button goes with the search: the keyboard stays in it.
          field.current?.focus()
        }}>{t('inbox.showAll')}</button>
      )}
    </form>
  )
}

/** The messages that wait, all or those of `sender`, as far as the agent read on. */
function Messages({ sender, onChanged: onChangedHere, onSignedOut }: Omit<Props, 'waiting'>) {
  const { t, rich, errorText } = useI18n()
  // How many are asked for at each reading, which starts from the first page: what is shown is of one moment,
  // and a message sorted by somebody else goes.
  const depth = useRef(pageSize)
  const load = useCallback((ownRefresh: OwnRefresh) => readTo(sender, depth.current, ownRefresh), [sender])
  // Read by the page itself, so that no change made on a page left before it touches what it shows.
  const { data, error: loadError, reload } = useLoad(load, onSignedOut)
  const messages = data?.messages ?? null
  // What the search found, said once as it is first read, and taken away for good once messages that went or came
  // make it untrue.
  const [found, setFound] = useState<{ count: number; more: boolean; holds: boolean } | null>(null)
  if (sender && data) {
    const count = data.messages.length
    const more = data.next !== null
    if (!found) setFound({ count, more, holds: true })
    else if (found.holds && !(found.more ? count >= found.count : count === found.count && !more)) {
      setFound({ ...found, holds: false })
    }
  }
  const outcome = (
    <p className="visually-hidden" role="status">
      {found?.holds && (found.count === 0
        ? t('inbox.noneFrom', { sender })
        : t(found.more ? 'inbox.foundOrMore' : 'inbox.found', { count: found.count, sender }))}
    </p>
  )
  // Mail is read every few seconds, so the list follows it.
  usePoll(reload)
  const onChanged = () => {
    void reload()
    onChangedHere()
  }
  const [readingOn, setReadingOn] = useState(false)
  const list = useRef<HTMLUListElement>(null)
  // The keyboard goes on from the first of the messages just added, which are above the button.
  const firstAdded = useRef<number | null>(null)
  useEffect(() => {
    const added = firstAdded.current === null ? undefined : list.current?.children[firstAdded.current]
    if (added instanceof HTMLElement) added.focus()
    // Once, and not at all when they could not be read: a later refresh takes the keyboard from nothing.
    if (added || loadError !== null) firstAdded.current = null
  }, [messages, loadError])
  async function more(held: number) {
    setReadingOn(true)
    firstAdded.current = held
    depth.current = held + pageSize
    await reload()
    setReadingOn(false)
  }
  const failed = loadError !== null && (
    <p className="error" role="alert">
      {loadError instanceof Refused && loadError.code === 'sender_not_whole' ? errorText(loadError) : t('error.loadFailed')}
    </p>
  )
  const [customers, setCustomers] = useState<CustomerEntry[] | null>(null)
  const [error, setError] = useState<unknown>(null)
  const { can, allCustomers } = useSession()
  const canSort = can('inbox.triage')
  // What the last action did, kept after its message has left the inbox.
  const [done, setDone] = useState<Done | null>(null)
  const doneLine = useRef<HTMLParagraphElement>(null)
  // The button that discards all goes with the messages: the keyboard goes on from what it did.
  useEffect(() => {
    if (done?.kind === 'allDiscarded') doneLine.current?.focus()
  }, [done])

  useEffect(() => {
    listCustomers().then(setCustomers, (e) => {
      if (e instanceof Unauthorized) onSignedOut()
      else setError(e)
    })
  }, [onSignedOut])

  function doneText(done: Done): string {
    switch (done.kind) {
      case 'opened':
        return t('inbox.opened', { number: done.ticket, subject: done.subject || t('inbox.noSubject') })
      case 'attached':
        return t('inbox.attached', { number: done.ticket })
      case 'discarded':
        return t('inbox.discarded', { sender: done.sender })
      case 'allDiscarded': {
        const discarded = t('inbox.allDiscarded', { count: done.discarded, sender: done.sender })
        if (!done.finished) return `${discarded} ${t('inbox.discardingStopped')}`
        const left = done.shown - done.discarded
        return left > 0 ? `${discarded} ${t('inbox.allDiscardedBut', { count: left })}` : discarded
      }
    }
  }

  if (messages === null) return <>{outcome}{failed}</>
  return (
    <>
      {outcome}
      {failed}
      {error !== null && <p className="error" role="alert">{errorText(error)}</p>}
      {done && (
        <p className={done.kind === 'allDiscarded' && !done.finished ? 'notice' : 'done'} role="status" ref={doneLine} tabIndex={-1}>
          {doneText(done)}{' '}
          {'ticket' in done && (
            <a href={ticketHref(done.ticket)}>{t('inbox.goToTicket', { number: done.ticket })}</a>
          )}
        </p>
      )}
      {!canSort && messages.length > 0 && <p className="notice">{t('inbox.readOnly')}</p>}
      {messages.length > 0 && <InboxTimeLimitLine onSignedOut={onSignedOut} />}
      {canSort && isAddress(sender) && messages.length > 0 && (
        <AllFromSender sender={sender} onChanged={onChanged} onDone={setDone} onSignedOut={onSignedOut} />
      )}
      {messages.length === 0 && sender ? (
        <Card><p className="empty">{t('inbox.noneFrom', { sender })}</p></Card>
      ) : messages.length === 0 ? (
        <Card>
          <p className="empty">{rich('inbox.empty', { link: (inner) => <a href={ticketsHref(defaultFilters)}>{inner}</a> })}</p>
          <p className="hint">{t(allCustomers ? 'inbox.emptyHint' : 'inbox.emptyHintLimited')}</p>
        </Card>
      ) : (
        <ul className="inbox" ref={list}>
          {messages.map((m) => (
            <li key={m.id} tabIndex={-1}>
              <InboxItem message={m} only={sender} customers={customers} canSort={canSort}
                onSignedOut={onSignedOut} onChanged={onChanged}
                onDone={(result) => { setDone(result); onChanged() }} />
            </li>
          ))}
        </ul>
      )}
      {data?.next && (
        <p className="inbox-more">
          <WaitingButton busy={readingOn} onClick={() => void more(messages.length)}>{t(readingOn ? 'bench.loading' : 'inbox.more')}</WaitingButton>
        </p>
      )}
    </>
  )
}

/**
 * All the messages of the address the inbox is narrowed to, to discard at once: how many they are is read when the
 * agent asks, shown to confirm, and those alone are discarded, not the ones that come meanwhile.
 */
function AllFromSender({ sender, onChanged, onDone, onSignedOut }: {
  sender: string
  onChanged: () => void
  onDone: (done: Done) => void
  onSignedOut: () => void
}) {
  const { t, rich } = useI18n()
  const { busy, error, run } = useAction(onSignedOut)

  const discardAll = () => void run(async () => {
    const { messages: shown, as_of: asOf } = await countInboxFrom(sender)
    if (shown > 0 && !window.confirm(t('inbox.confirmDiscardAll', { count: shown, sender }))) return
    try {
      const { discarded, finished } = shown > 0 ? await discardAllFrom(sender, asOf) : { discarded: 0, finished: true }
      onDone({ kind: 'allDiscarded', sender, discarded, shown, finished })
    } finally {
      // Also when it stopped halfway: some of them are gone.
      onChanged()
    }
  })

  return (
    <div className="inbox-limit-line">
      <p>{rich('inbox.onlyOf', { sender: <strong>{sender}</strong> })}</p>
      <WaitingButton className="quiet" busy={busy} onClick={discardAll}>{t('inbox.discardAll')}</WaitingButton>
      <p className="visually-hidden" role="status">{busy ? t('inbox.discardingAll') : ''}</p>
      <Problem error={error} />
    </div>
  )
}

type Action = 'open' | 'attach' | null
/** Typed into the ticket number: not a number a ticket can have. */
const notATicket = Symbol('not a ticket number')

/** One message waiting in the inbox, on a card with what can be done with it. */
function InboxItem({ message: m, only, customers, canSort, onDone, onChanged, onSignedOut }: {
  message: InboxMessage
  /** What the inbox is narrowed to; '' for nothing. */
  only: string
  customers: CustomerEntry[] | null
  /** Whether the agent's role allows sorting the inbox; without it the message is only read. */
  canSort: boolean
  onDone: (result: Done) => void
  /** Something changed that leaves the message in the inbox, such as a discarded proposal. */
  onChanged: () => void
  onSignedOut: () => void
}) {
  const { t, rich, errorText } = useI18n()
  const [action, setAction] = useState<Action>(null)
  const [chosen, setChosen] = useState<string | null>(null)
  const [ticketNumber, setTicketNumber] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  // Closing a form gives the keyboard back to the button that opened it.
  const openButton = useRef<HTMLButtonElement>(null)
  const attachButton = useRef<HTMLButtonElement>(null)
  const customerField = useRef<HTMLSelectElement>(null)
  const canOpen = !m.opening_needs_all_customers
  // One held back is for the customer whose ticket it would have opened, unless the agent chooses another.
  const customerId = chosen ?? customers?.find((c) => c.id === m.held_back?.customer.id)?.id ?? ''
  const sender = m.from_name ? `${m.from_name} <${m.from_address}>` : m.from_address
  // One without a usable sender has no address to look for.
  const address = isAddress(m.from_address) && m.from_address !== only.toLowerCase() ? (
    <a href={inboxOfHref(m.from_address)} title={t('inbox.onlyFrom', { address: m.from_address })}>{m.from_address}</a>
  ) : m.from_address
  /** Names the message for a screen reader, on its card and on each of the buttons all cards have. */
  const named = t('inbox.messageNamed', {
    subject: m.subject || t('inbox.noSubject'), sender: m.from_name || m.from_address,
  })

  // The customers may come after the form is opened: the keyboard goes to their field once it can
  // be used, if it is still on the button that opened the form.
  useEffect(() => {
    if (action === 'open' && customers && document.activeElement === openButton.current) customerField.current?.focus()
  }, [action, customers])

  async function run(work: () => Promise<Done>) {
    setBusy(true)
    setError(null)
    try {
      onDone(await work())
    } catch (e) {
      if (e instanceof Unauthorized) onSignedOut()
      else setError(e)
    } finally {
      setBusy(false)
    }
  }

  function open(event: FormEvent) {
    event.preventDefault()
    if (!customerId) return
    void run(async () => {
      const number = await openTicketFromInbox(m.id, customerId)
      return { kind: 'opened', ticket: number, subject: m.subject }
    })
  }

  function attach(event: FormEvent) {
    event.preventDefault()
    const number = Number(ticketNumber)
    if (!Number.isInteger(number) || number < 1) {
      setError(notATicket)
      return
    }
    void run(async () => {
      await attachInboxMessage(m.id, number)
      return { kind: 'attached', ticket: number }
    })
  }

  function discard() {
    if (!window.confirm(t('inbox.confirmDiscard', { sender }))) return
    void run(async () => {
      await discardInboxMessage(m.id)
      return { kind: 'discarded', sender }
    })
  }

  /** What an accepted proposal did, as the inbox's notice tells it. */
  function triageDone(done: TriageDone): Done {
    switch (done.kind) {
      case 'opened':
        return { kind: 'opened', ticket: done.ticket, subject: m.subject }
      case 'attached':
        return { kind: 'attached', ticket: done.ticket }
      case 'discarded':
        return { kind: 'discarded', sender }
    }
  }

  function choose(next: Action) {
    setAction(next)
    setError(null)
    // Not every browser gives the keyboard to a button that is clicked.
    if (next === 'open') openButton.current?.focus()
  }

  function cancel() {
    const opener = action === 'open' ? openButton : attachButton
    choose(null)
    opener.current?.focus()
  }

  return (
    <Card label={named} className="inbox-message">
      <div className="from">
        <span className="who">
          {m.from_name
            ? <><span className="name">{m.from_name}</span> &lt;{address}&gt;</>
            : <span className="name">{address}</span>}
          {m.automatic && <> <Tag>{t('inbox.automatic')}</Tag></>}
          {m.held_back && <> <Tag tone="warn">{t('inbox.manyFromAddress')}</Tag></>}
          {m.departed_from && <DepartedMarker from={m.departed_from} />}
          {m.time_limit && <> <TimeLimitTag standing={m.time_limit} /></>}
        </span>
        <span className="when"><ShortInstant at={m.received_at} /></span>
      </div>
      <h2>{m.subject || t('inbox.noSubject')}</h2>
      {m.answers_closed && (
        <p className="answers">
          {rich('inbox.answersClosed', { ticket: <FollowedTicket followed={m.answers_closed} /> })}
        </p>
      )}
      {m.held_back && <p className="answers">{t('inbox.heldBack', { customer: m.held_back.customer.name })}</p>}
      <MessageText message={m} named={named} sender={sender} onSignedOut={onSignedOut} />

      {m.proposal && (
        <InboxProposal proposal={m.proposal} canOpenTicket={canOpen} named={named} sender={sender}
          onSignedOut={onSignedOut} onDiscarded={onChanged}
          onDone={(done) => onDone(triageDone(done))} />
      )}

      {canSort && !canOpen && <p className="hint">{t('inbox.cannotOpen')}</p>}
      {canSort && (
        <div className="actions">
          {canOpen && (
            <button ref={openButton} type="button" className={action === 'open' ? 'current' : ''}
              aria-expanded={action === 'open'} aria-label={t('inbox.openNamed', { message: named })}
              disabled={busy} onClick={() => choose(action === 'open' ? null : 'open')}>{t('inbox.open')}</button>
          )}
          <button ref={attachButton} type="button" className={action === 'attach' ? 'current' : ''}
            aria-expanded={action === 'attach'} aria-label={t('inbox.attachNamed', { message: named })}
            disabled={busy} onClick={() => choose(action === 'attach' ? null : 'attach')}>{t('inbox.attach')}</button>
          <button type="button" className="quiet" aria-label={t('inbox.discardNamed', { message: named })}
            disabled={busy} onClick={discard}>{t('inbox.discard')}</button>
        </div>
      )}

      {canSort && canOpen && action === 'open' && (
        <form className="inline-form" onSubmit={open} aria-label={t('inbox.openNamed', { message: named })}>
          <label>
            {t('inbox.customer')}
            <select ref={customerField} required value={customerId} disabled={!customers}
              onChange={(e) => setChosen(e.target.value)}>
              <option value="">{customers ? t('customer.choose') : t('customer.loading')}</option>
              {customers?.map((c) => (
                <option key={c.id} value={c.id}>{c.is_help_desk ? t('customer.helpDesk', { name: c.name }) : c.name}</option>
              ))}
            </select>
          </label>
          <button type="submit" disabled={busy || !customerId}>{t('inbox.openSubmit')}</button>
          <button type="button" className="quiet" disabled={busy} onClick={cancel}>{t('inbox.cancel')}</button>
        </form>
      )}
      {canSort && action === 'attach' && (
        <form className="inline-form" onSubmit={attach} aria-label={t('inbox.attachNamed', { message: named })}>
          <label>
            {t('inbox.ticketNumber')}
            <input type="number" min={1} step={1} required autoFocus inputMode="numeric"
              value={ticketNumber} onChange={(e) => setTicketNumber(e.target.value)} />
          </label>
          <button type="submit" disabled={busy || !ticketNumber}>{t('inbox.attachSubmit')}</button>
          <button type="button" className="quiet" disabled={busy} onClick={cancel}>{t('inbox.cancel')}</button>
        </form>
      )}
      {error !== null && (
        <p className="error" role="alert">{error === notATicket ? t('inbox.notATicket') : errorText(error)}</p>
      )}
    </Card>
  )
}

/**
 * The message's text: the preview the list has and, when there is more, a button that opens the
 * whole of it below. It is read each time the agent opens it, as a passage can have been removed from it
 * since; the list's refreshes neither close it nor read it again.
 */
function MessageText({ message: m, named, sender, onSignedOut }: {
  message: InboxMessage
  /** The message in words, for the button's name. */
  named: string
  sender: string
  onSignedOut: () => void
}) {
  const i18n = useI18n()
  const { t, errorText } = i18n
  const [whole, setWhole] = useState<WholeInboxMessage | null>(null)
  const [open, setOpen] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const id = useId()

  if (m.text_not_kept) return <p className="body">{textNotKeptWords(m.text_not_kept, i18n)}</p>
  // Some messages have no text, as one that is only a picture.
  if (!m.preview) return null
  const preview = <WithMarks text={m.preview} marks={m.preview_removed_passages} />
  if (!m.preview_is_cut) return <p className="body">{preview}</p>

  async function toggle() {
    if (loading) return
    setError(null)
    if (open) {
      setOpen(false)
      return
    }
    setLoading(true)
    try {
      setWhole(await getInboxMessage(m.id))
      setOpen(true)
    } catch (e) {
      if (e instanceof Unauthorized) onSignedOut()
      else setError(e)
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      {open && whole ? (
        // It scrolls when long, so it takes the focus for the keyboard to scroll it.
        <div id={id} className="body whole" role="region" tabIndex={0}
          aria-label={t('inbox.wholeText', { sender })}><WithMarks text={whole.body_text} marks={whole.removed_passages} /></div>
      ) : (
        <p className="body">{preview}…</p>
      )}
      <p className="read-whole">
        <button type="button" className="link" aria-expanded={open} aria-controls={open ? id : undefined}
          aria-label={t(open ? 'inbox.showPreviewNamed' : 'inbox.showWholeNamed', { message: named })}
          onClick={() => void toggle()}>{t(open ? 'inbox.showPreview' : 'inbox.showWhole')}</button>
        <span role="status">{loading && t('inbox.loadingWhole')}</span>
      </p>
      {error !== null && <p className="error" role="alert">{errorText(error)}</p>}
    </>
  )
}
