// A text drawn as a QR code to scan. Dark on light in both themes: not every reader takes the other way round.
import { qrCode } from './qrModules'

/** The light border that a reader needs around a code, in modules. */
const margin = 4

/** `label`: what the picture is, for who does not see it. Nothing is drawn of a text too long for a code. */
export function QrCode({ text, label }: { text: string; label: string }) {
  const code = qrCode(text)
  if (!code) return null
  const size = code.length + 2 * margin
  // Each row's dark runs, as one path: modules drawn apart would show seams between them.
  const path = code.flatMap((modules, row) =>
    [...modules.map((dark) => (dark ? '1' : '0')).join('').matchAll(/1+/g)].map(({ 0: run, index }) =>
      `M${index + margin} ${row + margin}h${run.length}v1h-${run.length}z`)).join('')
  return (
    <svg className="qr-code" viewBox={`0 0 ${size} ${size}`} role="img" aria-label={label}>
      <path d={path} />
    </svg>
  )
}
