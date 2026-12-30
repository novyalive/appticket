// The switch of the shortcuts that are a single key, on the account page: the agent's own, which the
// core keeps, for who dictates to the computer or presses a key unawares.
import { useEffect, useId, useRef } from 'react'
import { switchSingleKeyShortcuts } from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { useSession } from './session'
import { findKey, keysAlone } from './shortcuts'
import { useAction } from './useAction'

/** The switch's id, for the list of the shortcuts to send the keyboard to it (Find.tsx). */
export const singleKeysSwitchId = 'single-key-shortcuts'

export function SingleKeysSwitch({ ledTo, onSignedOut }: {
  /** Whether the address leads to it: it takes the keyboard. */
  ledTo: boolean
  onSignedOut: () => void
}) {
  const { t, locale } = useI18n()
  const { agent, ownChanged, refresh } = useSession()
  const action = useAction(onSignedOut)
  const input = useRef<HTMLInputElement>(null)
  const hintId = useId()
  const on = agent.single_key_shortcuts

  // By hand: the address names a page of the UI, which the browser takes to no element of it.
  useEffect(() => {
    if (ledTo) input.current?.focus()
  }, [ledTo])

  function toggle() {
    // Not by disabling the switch, which would lose the keyboard's place.
    if (action.busy) return
    void action.run(async () => {
      try {
        await switchSingleKeyShortcuts(!on)
      } catch (error) {
        // The answer may be all that was lost: the switch then says what is so. The problem is shown
        // without waiting for it, as the core may not answer this either.
        void refresh().catch(() => {})
        throw error
      }
      ownChanged({ single_key_shortcuts: !on })
    })
  }

  return (
    <Card title={t('shortcuts.title')}>
      <div className="single-keys">
        <label className="switch">
          <input ref={input} id={singleKeysSwitchId} type="checkbox" role="switch" checked={on} onChange={toggle}
            aria-describedby={hintId} aria-disabled={action.busy || undefined} aria-busy={action.busy || undefined} />
          <span>{t('account.singleKeys')}</span>
        </label>
        {/* The switch says it to screen readers. */}
        <span className="muted" aria-hidden="true">{t(on ? 'account.singleKeys.on' : 'account.singleKeys.off')}</span>
      </div>
      <p className="hint" id={hintId}>
        {t('account.singleKeys.hint', {
          keys: new Intl.ListFormat(locale).format(Object.values(keysAlone).map((key) => t(key))),
          find: t(findKey()),
          send: t('composer.sendKey'),
        })}
      </p>
      <Problem error={action.error} />
    </Card>
  )
}
