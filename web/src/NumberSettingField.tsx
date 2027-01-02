// A setting that is a number, where it is set: a sentence with the number in it and a button to save it. What saving it
// asks first, as of a shorter retention time, is of whoever shows it.
import { useRef, useState, type FormEvent, type ReactNode } from 'react'
import { Problem } from './Problem'
import { useI18n } from './i18n/context'
import { useToast } from './toastContext'
import { useAction } from './useAction'
import { focusFirstInput } from './useKeyboardPlace'

export function NumberSettingField({ now, least, most, sentence, label, saveLabel, saved, save, reload, onChanged, onSignedOut }: {
  /** The number there is. */
  now: number
  /** The limits that the core and its database hold. */
  least: number
  most: number
  /** The sentence around the field. */
  sentence: (field: ReactNode) => ReactNode
  /** Of the field and of the button, for who does not see what they are in. */
  label: string
  saveLabel: string
  /** Told once it is saved. */
  saved: string
  /** Sets the number; false when the agent, asked to confirm it, did not. */
  save: (number: number) => Promise<boolean>
  reload: () => Promise<unknown>
  onChanged?: () => void
  onSignedOut: () => void
}) {
  const { t } = useI18n()
  const action = useAction(onSignedOut)
  const toast = useToast()
  // What was edited and not saved yet; null follows the number there is.
  const [draft, setDraft] = useState<string | null>(null)
  const form = useRef<HTMLFormElement>(null)

  function edit(number: string) {
    action.clear()
    // Put back to what is set, it is no longer edited.
    setDraft(number === String(now) ? null : number)
  }

  async function submit(event: FormEvent) {
    event.preventDefault()
    // Not by disabling the button, which would lose the keyboard's place when the core refuses.
    if (!draft || action.busy) return
    const from = document.activeElement
    let confirmed = true
    const ok = await action.run(async () => {
      confirmed = await save(Number(draft))
    })
    if (!confirmed) return
    // Also when it was refused: the number may no longer be the one shown.
    await reload()
    if (!ok) return
    setDraft(null)
    // The button goes off: the keyboard, unless the agent has moved on, goes back to the number.
    focusFirstInput(form.current, from)
    toast({ message: saved })
    onChanged?.()
  }

  return (
    <>
      <form ref={form} className="setting-form" onSubmit={(event) => void submit(event)}>
        <div>
          {sentence(
            <input type="number" required min={least} max={most} step={1} inputMode="numeric" aria-label={label}
              readOnly={action.busy} value={draft ?? String(now)} onChange={(e) => edit(e.target.value)} />,
          )}
        </div>
        <button type="submit" disabled={!draft} aria-label={saveLabel}>{t('action.save')}</button>
      </form>
      <Problem error={action.error} />
    </>
  )
}
