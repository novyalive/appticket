// Something the help desk turns on knowingly, as figures per agent or the recording of the work on tickets:
// whether it is on, and the button that turns it on or off, after a notice when it turns it on.
import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { WorkingStateMark } from './StateMark'
import { useToast } from './toastContext'
import { useAction } from './useAction'

/** What it says, in the agent's language. */
export interface SwitchWords {
  /** Whether it is on. */
  state: string
  /** What that means. */
  meaning: string
  /** Of the button that opens the notice. */
  turnOn: string
  turnOff: string
  notice: string
  /** What the notice says, a paragraph each. */
  noticeParts: string[]
  /** Of the button that turns it on, once the notice is read. */
  confirm: string
  confirmOff: string
  turnedOn: string
  turnedOff: string
}

/** Whether it is on, in words beside the mark, and since when or who made it so. */
export function SwitchState({ on, since, children }: { on: boolean; since: ReactNode; children: ReactNode }) {
  return (
    <p className="switch-state">
      <WorkingStateMark state={on ? 'on' : 'off'}>{children}</WorkingStateMark>
      {since && <span className="hint">{since}</span>}
    </p>
  )
}

export function SwitchWithNotice({ on, unconfirmed = false, since, words, noticeAlso, ready = true, maySwitch, switchTo, reload, onSignedOut }: {
  on: boolean
  /** It is on, but does nothing until an agent confirms it: it can be turned on, with the notice, and off. */
  unconfirmed?: boolean
  /** Since when, or who and when, beside the state. */
  since: ReactNode
  words: SwitchWords
  /** What else the notice says, which depends on how things are as it opens. */
  noticeAlso?: ReactNode
  /** Whether what else the notice says is there to be read: it is not turned on before. */
  ready?: boolean
  /** Whether the agent may turn it on or off. */
  maySwitch: boolean
  switchTo: (on: boolean) => Promise<void>
  /** Reads again how it is, once it was turned on or off, or refused. */
  reload: () => Promise<unknown>
  onSignedOut: () => void
}) {
  const { t } = useI18n()
  const action = useAction(onSignedOut)
  const toast = useToast()
  const [reading, setReading] = useState(false)
  const notice = useRef<HTMLDivElement>(null)
  const button = useRef<HTMLButtonElement>(null)
  // What was pressed goes, with the notice or with the button that opens it: the keyboard follows,
  // to the notice as it opens and to the button as it closes.
  const moveFocus = useRef(false)
  const noticeId = useId()
  const canTurnOn = !on || unconfirmed
  // Another agent may have turned it on while this one read the notice.
  if (reading && !canTurnOn) setReading(false)

  useEffect(() => {
    if (!moveFocus.current) return
    moveFocus.current = false
    ;(reading ? notice : button).current?.focus()
  }, [reading])

  function show(open: boolean) {
    moveFocus.current = true
    action.clear()
    setReading(open)
  }

  function change(to: boolean) {
    // Not by disabling the button, which would lose the keyboard's place when the core refuses.
    if (action.busy || (to && !ready)) return
    if (!to && !window.confirm(words.confirmOff)) return
    void action.run(() => switchTo(to)).then(async (ok) => {
      // Also when it was refused: it may no longer be as it is shown, and then the notice goes.
      moveFocus.current = to
      await reload()
      if (!ok) return
      toast({ message: to ? words.turnedOn : words.turnedOff })
      if (to) show(false)
      else if (unconfirmed) button.current?.focus()
    })
  }

  return (
    <>
      <SwitchState on={on && !unconfirmed} since={since}>{words.state}</SwitchState>
      <p>{words.meaning}</p>
      {maySwitch && (reading && canTurnOn ? (
        <div ref={notice} className="warning switch-notice" role="group" aria-labelledby={noticeId} tabIndex={-1}>
          <h3 id={noticeId}>{words.notice}</h3>
          {words.noticeParts.map((part) => <p key={part}>{part}</p>)}
          {noticeAlso}
          <Problem error={action.error} />
          <div className="role-actions">
            <button type="button" className="primary" aria-disabled={!ready || undefined} onClick={() => change(true)}>{words.confirm}</button>
            <button type="button" className="quiet" onClick={() => { if (!action.busy) show(false) }}>{t('action.cancel')}</button>
          </div>
        </div>
      ) : (
        <>
          <Problem error={action.error} />
          <div className="role-actions">
            {!canTurnOn
              ? <button ref={button} type="button" onClick={() => change(false)}>{words.turnOff}</button>
              : <button ref={button} type="button" onClick={() => show(true)}>{words.turnOn}</button>}
            {unconfirmed && <button type="button" onClick={() => change(false)}>{words.turnOff}</button>}
          </div>
        </>
      ))}
    </>
  )
}
