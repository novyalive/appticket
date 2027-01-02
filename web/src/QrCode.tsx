// A QR code to scan. Dark on light in both themes: not every reader takes the other way round.

/** The light border that a reader needs around a code, in modules. */
const margin = 4

/** How wide a module is at least, and the whole picture, in pixels, where there is room: a longer text has more modules. */
const moduleWidth = 4
const leastWidth = 208

/** `code`: its modules, row by row (qrModules.ts). `label`: what the picture is, for who does not see it. */
export function QrCode({ code, label }: { code: boolean[][]; label: string }) {
  const size = code.length + 2 * margin
  // Each row's dark runs, as one path: modules drawn apart would show seams between them.
  const path = code.flatMap((modules, row) =>
    [...modules.map((dark) => (dark ? '1' : '0')).join('').matchAll(/1+/g)].map(({ 0: run, index }) =>
      `M${index + margin} ${row + margin}h${run.length}v1h-${run.length}z`)).join('')
  return (
    <svg className="qr-code" width={Math.max(leastWidth, size * moduleWidth)} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={label}>
      <path d={path} />
    </svg>
  )
}
