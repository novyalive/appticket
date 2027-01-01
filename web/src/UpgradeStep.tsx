// The guided step of an installation that was upgraded, in Administration: how many closed tickets, departed requesters,
// discarded messages and stored originals of e-mails there are, the two times or a switch to leave off, and then what
// it does at once, to be confirmed. Nothing is saved before that: left halfway, it begins again from the start.
import { useCallback, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import {
  confirmUpgradeStep, getDiscardedMessagesConcerned, getPersonalDataConcerned, getUpgradeStep, Refused,
  type DiscardedMessagesConcerned, type PersonalDataConcerned, type PersonalDataKept, type UpgradeStepState,
} from './api/client'
import { Card } from './Card'
import { afterUpgradeHref } from './docs'
import { useI18n } from './i18n/context'
import { limits, roomWords, timeIn, useRetentionWords } from './personalDataWords'
import { Problem } from './Problem'
import { useToast } from './toastContext'
import { useAction, useLoad } from './useAction'
import { WaitingButton } from './WaitingButton'

/** A switch as chosen in the form: null while nothing was, and the time as it is in its field. */
interface Choice {
  on: boolean | null
  time: string
}

/** What was chosen, null for a switch that stays off, and what it concerns as the core said it last. */
interface Checked {
  months: number | null
  days: number | null
  tickets: PersonalDataConcerned
  messages: DiscardedMessagesConcerned
  originals: UpgradeStepState
}

export function UpgradeStep({ kept, reload, onSignedOut }: {
  kept: PersonalDataKept
  /** Reads again how it is set, once it was confirmed here or by another agent. */
  reload: () => Promise<void>
  onSignedOut: () => void
}) {
  const i18n = useI18n()
  const { t, rich, errorText } = i18n
  const toast = useToast()
  const checking = useAction(onSignedOut)
  const confirming = useAction(onSignedOut)
  const words = useRetentionWords()
  const { data: originals, error } = useLoad(getUpgradeStep, onSignedOut)
  // What was on already is proposed as it was; what was not is for the agent to choose.
  const [tickets, setTickets] = useState<Choice>({ on: kept.retention.on || null, time: String(kept.retention.months) })
  const [discarded, setDiscarded] = useState<Choice>({ on: kept.discarded_messages.on || null, time: String(kept.discarded_messages.days) })
  const [checked, setChecked] = useState<Checked | null>(null)
  const id = useId()
  // The form and what it is confirmed with take each other's place, and the keyboard follows.
  const notice = useRef<HTMLDivElement>(null)
  const check = useRef<HTMLButtonElement>(null)
  const moveFocus = useRef(false)
  const reading = checked !== null
  useEffect(() => {
    if (!moveFocus.current) return
    moveFocus.current = false
    ;(reading ? notice.current : check.current)?.focus()
  }, [reading])

  /** Reads what was chosen concerns now. */
  async function read(months: number | null, days: number | null) {
    const [ofTickets, ofMessages, step] = await Promise.all([
      months === null ? { tickets: 0, requesters: 0 } : getPersonalDataConcerned(months),
      days === null ? { messages: 0 } : getDiscardedMessagesConcerned(days),
      getUpgradeStep(),
    ])
    setChecked({ months, days, tickets: ofTickets, messages: ofMessages, originals: step })
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    if (checking.busy) return
    moveFocus.current = true
    void checking.run(() => read(tickets.on ? Number(tickets.time) : null, discarded.on ? Number(discarded.time) : null))
  }

  async function confirm({ months, days, tickets: ofTickets, messages: ofMessages, originals: step }: Checked) {
    const ok = await confirming.run(async () => {
      try {
        await confirmUpgradeStep({ months, days, confirmed: { ...ofTickets, ...ofMessages, originals: step.originals } })
      } catch (refused) {
        if (refused instanceof Refused && refused.code === 'upgrade_step_done') {
          // Another agent was first: the page shows what they chose.
          toast({ message: errorText(refused), rank: 'refusal' })
          await reload()
          return
        }
        // It may concern something else by now: what is confirmed next is read again.
        await read(months, days).catch(() => {})
        throw refused
      }
      toast({ message: t('upgradeStep.done') })
      await reload()
    })
    if (!ok) notice.current?.focus()
  }

  /** What else goes with the originals of messages that could not be read, after a sentence about all of them. */
  const unreadable = ({ originals_unreadable: count }: UpgradeStepState) =>
    (count > 0 ? ` ${t('upgradeStep.originalsUnreadable', { count })}` : '')

  function back() {
    if (confirming.busy) return
    moveFocus.current = true
    confirming.clear()
    setChecked(null)
  }

  return (
    <Card title={t('upgradeStep.title')} line={t('upgradeStep.line')} className="upgrade-step">
      {checked ? (
        <div ref={notice} className="warning switch-notice" role="group" aria-labelledby={`${id}-check`} tabIndex={-1}>
          <h3 id={`${id}-check`}>{t('upgradeStep.check')}</h3>
          <ul>
            <li>
              {checked.months === null ? t('upgradeStep.ticketsStay')
                : t('upgradeStep.ticketsGo', { ...words.ticketsAndRequesters(checked.tickets), months: words.months(checked.months) })}
            </li>
            <li>
              {checked.days === null ? t('upgradeStep.messagesStay')
                : t('upgradeStep.messagesGo', { ...words.messages(checked.messages), days: words.days(checked.days) })}
            </li>
            {checked.originals.originals > 0 && (
              <li>
                {t('upgradeStep.originalsGo', { count: checked.originals.originals, room: roomWords(checked.originals.originals_bytes, i18n) })}
                {unreadable(checked.originals)}
              </li>
            )}
          </ul>
          <p><strong>{t('upgradeStep.forGood')}</strong></p>
          <Problem error={confirming.error} />
          <div className="role-actions">
            <WaitingButton className="primary" busy={confirming.busy} onClick={() => void confirm(checked)}>{t('upgradeStep.confirm')}</WaitingButton>
            <button type="button" className="quiet" onClick={back}>{t('upgradeStep.back')}</button>
          </div>
        </div>
      ) : (
        <form className="stacked" onSubmit={submit}>
          <Part name={`${id}-tickets`} choice={tickets} setChoice={setTickets} limits={limits.months} count={getPersonalDataConcerned} onSignedOut={onSignedOut}
            title={t('personalData.title')} what={t('upgradeStep.ticketsWhat')} now={(concerned) => t('upgradeStep.ticketsNow', words.ticketsAndRequesters(concerned))}
            on={t('upgradeStep.ticketsOn')} off={t('upgradeStep.ticketsOff')}
            sentence="personalData.field" label={t('personalData.months')} />
          <Part name={`${id}-messages`} choice={discarded} setChoice={setDiscarded} limits={limits.days} count={getDiscardedMessagesConcerned} onSignedOut={onSignedOut}
            title={t('discardedMessages.title')} what={t('upgradeStep.messagesWhat')} now={(concerned) => t('upgradeStep.messagesNow', words.messages(concerned))}
            on={t('upgradeStep.messagesOn')} off={t('upgradeStep.messagesOff')}
            sentence="discardedMessages.field" label={t('discardedMessages.days')} />
          <section aria-labelledby={`${id}-originals`}>
            <h3 id={`${id}-originals`}>{t('upgradeStep.originals')}</h3>
            <Problem error={error} />
            <p role="status">
              {originals ? <strong>{originals.originals === 0 ? t('upgradeStep.originalsNone')
                : t('upgradeStep.originalsNow', { count: originals.originals, room: roomWords(originals.originals_bytes, i18n) })}
                {unreadable(originals)}</strong>
                : error === null && t('upgradeStep.counting')}
            </p>
            {originals?.originals !== 0 && (
              <p>{rich('upgradeStep.originalsWhat', { link: (inner) => <a href={afterUpgradeHref} target="_blank" rel="noopener noreferrer">{inner}</a> })}</p>
            )}
          </section>
          <p>{t('upgradeStep.nothingYet')}</p>
          <Problem error={checking.error} />
          <div className="role-actions">
            <button ref={check} type="submit" className="primary waits" aria-disabled={checking.busy || undefined}>{t('upgradeStep.toCheck')}</button>
          </div>
        </form>
      )}
    </Card>
  )
}

/** One of the two switches: what it is about, how many the time in its field concerns, and whether to turn it on. */
function Part<N>({ name, title, what, now, on, off, sentence, label, limits, choice, setChoice, count, onSignedOut }: {
  name: string
  title: string
  what: string
  now: (concerned: N) => string
  on: string
  off: string
  /** The sentence around the field. */
  sentence: 'personalData.field' | 'discardedMessages.field'
  /** Of the field, for who does not see what it is in. */
  label: string
  limits: { shortest: number; longest: number }
  choice: Choice
  setChoice: (choice: Choice) => void
  count: (time: number) => Promise<N>
  onSignedOut: () => void
}) {
  const { t, rich } = useI18n()
  const [counted, setCounted] = useState(() => timeIn(choice.time, limits))
  const wanted = timeIn(choice.time, limits)
  // Not at each digit: counting may read every ticket.
  useEffect(() => {
    if (wanted === null || wanted === counted) return
    const pause = setTimeout(() => setCounted(wanted), 500)
    return () => clearTimeout(pause)
  }, [wanted, counted])
  const load = useCallback(async () => (counted === null ? null : { concerned: await count(counted) }), [counted, count])
  const { data, error } = useLoad(load, onSignedOut)
  const field = (
    <input type="number" required min={limits.shortest} max={limits.longest} step={1} inputMode="numeric" aria-label={label}
      value={choice.time} disabled={choice.on === false} onChange={(e) => setChoice({ ...choice, time: e.target.value })} />
  )
  const sentenceWith = (input: ReactNode) =>
    (sentence === 'personalData.field' ? rich(sentence, { months: input }) : rich(sentence, { days: input }))
  const option = (value: boolean, words: string) => (
    <label>
      <input type="radio" name={name} required checked={choice.on === value} onChange={() => setChoice({ ...choice, on: value })} />
      {words}
    </label>
  )
  return (
    <fieldset aria-describedby={`${name}-what ${name}-now`}>
      <legend><h3>{title}</h3></legend>
      <p id={`${name}-what`}>{what}</p>
      {option(true, on)}
      <div className="after-option">
        <div className="setting-form"><div>{sentenceWith(field)}</div></div>
        <Problem error={error} />
        <p id={`${name}-now`} role="status">
          {wanted === null ? null : data && counted === wanted ? <strong>{now(data.concerned)}</strong> : error === null && t('upgradeStep.counting')}
        </p>
      </div>
      {option(false, off)}
    </fieldset>
  )
}
