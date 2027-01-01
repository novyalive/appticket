// The card of a requester's page from which those who manage personal data anonymise them: what is missing
// before it can be done, or the panel that does it (AnonymisePanel.tsx). Once done, what is left to check.
import { useCallback, useEffect, useRef, useState } from 'react'
import { canBeAnonymised, forgetToCheck, keepToCheck, keptToCheck, nothingToCheck, surelyNotDone } from './anonymising'
import { AnonymisePanel, LeftToCheck, TicketNumbers } from './AnonymisePanel'
import { anonymiseRequester, previewAnonymisingRequester, type AnonymisingConcerns, type AnonymisingPreview, type RequesterDetail } from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { useSession } from './session'
import { useLoad } from './useAction'

export function AnonymiseRequester({ requester, onChanged, onSignedOut }: {
  requester: RequesterDetail
  /** They are anonymised: reads the page again. */
  onChanged: () => Promise<void>
  onSignedOut: () => void
}) {
  const { t } = useI18n()
  const { id, anonymised_at } = requester
  const me = useSession().agent.id
  const [toCheck, setToCheck] = useState(() => keptToCheck(me, id))
  const [open, setOpen] = useState(false)
  const [opened, setOpened] = useState(false)
  const confirmed = toCheck?.known === true
  const card = useRef<HTMLElement>(null)
  const lastRead = useRef<AnonymisingPreview>(null)
  const load = useCallback(async () => (lastRead.current = await previewAnonymisingRequester(id)), [id])
  const preview = useLoad(load, onSignedOut)
  const shown = preview.data
  const doneMeanwhile = !anonymised_at && !!shown?.anonymised_at

  // By somebody else, or by this agent when the answer was lost.
  useEffect(() => { if (doneMeanwhile) void onChanged() }, [doneMeanwhile, onChanged])

  async function start() {
    // What it concerns now, which may not be what it was as the page opened.
    await preview.reload()
    setOpen(true)
    setOpened(true)
  }

  async function confirm(name: string, seen: AnonymisingConcerns) {
    setToCheck(keepToCheck(me, id, seen))
    try {
      await anonymiseRequester(id, name, seen)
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
      {anonymised_at ? (opened || (toCheck && !nothingToCheck(toCheck))) && (
        <Card title={t('anonymising.checkTitle')} className="anonymising" ref={card}>
          <LeftToCheck check={toCheck} already={!confirmed} />
        </Card>
      ) : (
        <Card title={t('anonymising.card')} className="danger-zone anonymising" ref={card}>
          <p className="hint">{t('anonymising.requesterHint')}</p>
          {shown && !shown.anonymised_at && !canBeAnonymised(shown) && <Missing preview={shown} />}
          {shown && canBeAnonymised(shown) && (
            <div className="danger-row">
              <button type="button" className="danger" onClick={() => void start()}>{t('anonymising.open')}</button>
            </div>
          )}
          <Problem error={preview.error} />
        </Card>
      )}
      {open && shown && (
        <AnonymisePanel preview={shown} confirmed={confirmed} toCheck={toCheck} who={t('anonymising.requesterWho')} missing={<Missing preview={shown} />}
          onConfirm={confirm} onRead={async () => { await preview.reload(); return lastRead.current ?? shown }}
          fallback={card} onClosed={() => setOpen(false)} onSignedOut={onSignedOut} />
      )}
    </>
  )
}

/** Why they cannot be anonymised yet. */
function Missing({ preview: { departed_at, not_closed } }: { preview: AnonymisingPreview }) {
  const { t } = useI18n()
  return (
    <div>
      <p>{t('anonymising.missing')}</p>
      <ul>
        {departed_at === null && <li>{t('anonymising.requesterNotDeparted')}</li>}
        {not_closed.length > 0 && (
          <li>{t('anonymising.notClosed', { count: not_closed.length })} <TicketNumbers numbers={not_closed} /></li>
        )}
      </ul>
    </div>
  )
}
