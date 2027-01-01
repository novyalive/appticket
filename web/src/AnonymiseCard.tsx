// The card of a page from which those who manage personal data anonymise whose it is, a requester or a customer:
// what is missing before it can be done, or the panel that does it (AnonymisePanel.tsx). Once done, what is left
// to check.
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { doneSince, forgetToCheck, keepToCheck, keptToCheck, nothingToCheck, surelyNotDone, type Preview } from './anonymising'
import { AnonymisePanel, LeftToCheck, TicketNumbers } from './AnonymisePanel'
import { anonymisingWords, type Whose } from './anonymisingWords'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { useSession } from './session'
import { useLoad } from './useAction'

export function AnonymiseCard<P extends Preview>({ id, whose, done, read, ask, ready, goes, namesThatStay, missing, onChanged, onSignedOut }: {
  id: string
  whose: Whose
  /** It is anonymised, or under way, as the page shows it. */
  done: boolean
  /** What it concerns now; keep it stable. */
  read: (id: string) => Promise<P>
  /** Asks the core to do it, for what the agent saw. */
  ask: (id: string, name: string, seen: P['concerns']) => Promise<void>
  /** Whether nothing is missing for it to be done. */
  ready: (preview: P) => boolean
  /** What goes of who they are, as items of a list. */
  goes: (concerns: P['concerns']) => ReactNode
  /** What stays with a name that may say whose it was, and can be given another first, as items of a list. */
  namesThatStay?: (preview: P) => ReactNode
  /** Why it cannot be done as they are now. */
  missing: (preview: P) => ReactNode
  /** It is done, or has begun: reads the page again. */
  onChanged: () => Promise<void>
  onSignedOut: () => void
}) {
  const { t } = useI18n()
  const me = useSession().agent.id
  const [toCheck, setToCheck] = useState(() => keptToCheck(me, id))
  const [open, setOpen] = useState(false)
  const [opened, setOpened] = useState(false)
  const confirmed = toCheck?.known === true
  const card = useRef<HTMLElement>(null)
  const lastRead = useRef<P>(null)
  const load = useCallback(async () => (lastRead.current = await read(id)), [id, read])
  const preview = useLoad(load, onSignedOut)
  const shown = preview.data
  const doneMeanwhile = !done && !!shown && doneSince(shown) !== null

  // By somebody else, or by this agent when the answer was lost.
  useEffect(() => { if (doneMeanwhile) void onChanged() }, [doneMeanwhile, onChanged])

  async function start() {
    // What it concerns now, which may not be what it was as the page opened.
    await preview.reload()
    setOpen(true)
    setOpened(true)
  }

  async function confirm(name: string, seen: P['concerns']) {
    setToCheck(keepToCheck(me, id, seen))
    try {
      await ask(id, name, seen)
    } catch (e) {
      if (surelyNotDone(e)) {
        forgetToCheck(me, id)
        setToCheck(null)
      }
      throw e
    }
    setToCheck(keepToCheck(me, id, seen, true))
    void onChanged()
  }

  return (
    <>
      {/* Once the panel was open the card stays, which takes the keyboard back when it closes. */}
      {done ? (opened || (toCheck && !nothingToCheck(toCheck))) && (
        <Card title={t('anonymising.checkTitle')} className="anonymising" ref={card}>
          <LeftToCheck whose={whose} check={toCheck} already={!confirmed} />
        </Card>
      ) : (
        <Card title={t('anonymising.card')} className="danger-zone anonymising" ref={card}>
          <p className="hint">{t(anonymisingWords[whose].hint)}</p>
          {shown && doneSince(shown) === null && !ready(shown) && missing(shown)}
          {shown && ready(shown) && (
            <div className="danger-row">
              <button type="button" className="danger" onClick={() => void start()}>{t('anonymising.open')}</button>
            </div>
          )}
          <Problem error={preview.error} />
        </Card>
      )}
      {open && shown && (
        <AnonymisePanel whose={whose} preview={shown} ready={ready(shown)} confirmed={confirmed} toCheck={toCheck}
          goes={goes(shown.concerns)} namesThatStay={namesThatStay?.(shown)} missing={missing(shown)}
          onConfirm={confirm} onRead={async () => { await preview.reload(); return lastRead.current ?? shown }}
          fallback={card} onClosed={() => setOpen(false)} onSignedOut={onSignedOut} />
      )}
    </>
  )
}

/** Why it cannot be done yet: `reasons`, as items of a list, and the tickets that are not closed. */
export function MissingToAnonymise({ whose, reasons, notClosed }: { whose: Whose; reasons: ReactNode; notClosed: readonly number[] }) {
  const { t } = useI18n()
  return (
    <div>
      <p>{t('anonymising.missing')}</p>
      <ul>
        {reasons}
        {notClosed.length > 0 && (
          <li>{t(anonymisingWords[whose].notClosed, { count: notClosed.length })} <TicketNumbers numbers={notClosed} /></li>
        )}
      </ul>
    </div>
  )
}
