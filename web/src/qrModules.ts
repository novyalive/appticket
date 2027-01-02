// A text as a QR code, made by the page itself so that nothing of it reaches another service: the key of an
// agent's authenticator app is in it. After ISO/IEC 18004, with what such an address needs and no more: byte
// mode, error correction level M, versions 1 to 20.

/** Rows of modules, from the top: true is a dark one. Without the margin of 4 light modules to leave around. */
export type QrCode = boolean[][]

/** For each version, how many error correction codewords each block has, and how many blocks (table 9, level M). */
const blocksOfVersion: readonly (readonly [correction: number, blocks: number])[] = [
  [10, 1], [16, 1], [26, 1], [18, 2], [24, 2], [16, 4], [18, 4], [22, 4], [22, 5], [26, 5],
  [30, 5], [22, 8], [22, 9], [24, 9], [24, 10], [28, 10], [28, 11], [26, 13], [26, 14], [26, 16],
]

const byteMode = 0b0100
/** Fill what the text leaves of the codewords, in turn. */
const padding = [0xec, 0x11]

/** The QR code of `text`, or null when it is too long for the versions there are: 666 bytes. */
export function qrCode(text: string): QrCode | null {
  const bytes = new TextEncoder().encode(text)
  for (let version = 1; version <= blocksOfVersion.length; version++) {
    const grid = withFunctionPatterns(version)
    const codewords = Math.floor(grid.free.length / 8)
    const [correction, blocks] = blocksOfVersion[version - 1]
    const data = dataCodewords(bytes, version, codewords - correction * blocks)
    if (data) return masked(grid, bitsOf(interleaved(data, correction, blocks)), version)
  }
  return null
}

/** The mode, the length, the text and the padding, in `capacity` codewords; null when they do not fit. */
function dataCodewords(bytes: Uint8Array, version: number, capacity: number): number[] | null {
  const lengthBits = version < 10 ? 8 : 16
  if (4 + lengthBits + 8 * bytes.length > 8 * capacity) return null
  const bits = [...digits(byteMode, 4), ...digits(bytes.length, lengthBits), ...bitsOf([...bytes])]
  // The terminator, as far as there is room, and then to the end of a codeword.
  while (bits.length % 8 !== 0 || bits.length < Math.min(8 * capacity, 4 + lengthBits + 8 * bytes.length + 4)) bits.push(0)
  const codewords = Array.from({ length: bits.length / 8 }, (_, at) => number(bits.slice(8 * at, 8 * at + 8)))
  for (let at = 0; codewords.length < capacity; at++) codewords.push(padding[at % 2])
  return codewords
}

/** The `many` binary digits of `value`, the most significant first. */
const digits = (value: number, many: number) => Array.from({ length: many }, (_, at) => (value >> (many - 1 - at)) & 1)
const number = (bits: number[]) => bits.reduce((value, bit) => (value << 1) | bit, 0)
const bitsOf = (codewords: number[]) => codewords.flatMap((codeword) => digits(codeword, 8))

/**
 * The codewords in the order they are drawn: one of each block in turn, the data first and then the error
 * correction. The blocks at the end have one codeword of data more where they cannot all have as many.
 */
function interleaved(data: number[], correction: number, blocks: number): number[] {
  const short = Math.floor(data.length / blocks)
  const longer = data.length % blocks
  const parts: number[][] = []
  for (let block = 0, at = 0; block < blocks; block++) {
    const length = short + (block >= blocks - longer ? 1 : 0)
    parts.push(data.slice(at, at + length))
    at += length
  }
  const corrections = parts.map((part) => errorCorrection(part, correction))
  const inTurn = (of: number[][], length: number) =>
    Array.from({ length }, (_, at) => of.flatMap((part) => part.slice(at, at + 1))).flat()
  return [...inTurn(parts, short + 1), ...inTurn(corrections, correction)]
}

/** The powers of 2 in the field of 256 elements that the standard uses, and which power each element is. */
const powers: number[] = []
const exponents: number[] = []
for (let exponent = 0, value = 1; exponent < 255; exponent++) {
  powers.push(value)
  exponents[value] = exponent
  value = value < 128 ? value << 1 : (value << 1) ^ 0x11d
}
const times = (a: number, b: number) => (a && b ? powers[(exponents[a] + exponents[b]) % 255] : 0)

/** The `many` Reed-Solomon codewords of a block: what is left of it divided by the generator polynomial. */
export function errorCorrection(block: number[], many: number): number[] {
  // (x - 2^0)(x - 2^1)…, from its second coefficient on: the first is 1.
  let generator = [1]
  for (let root = 0; root < many; root++) {
    const shifted = [...generator, 0]
    generator = shifted.map((coefficient, at) => coefficient ^ (at ? times(generator[at - 1], powers[root]) : 0))
  }
  const divisor = generator.slice(1)
  return block.reduce((left, codeword) => {
    const factor = codeword ^ left[0]
    return divisor.map((coefficient, at) => (left[at + 1] ?? 0) ^ times(coefficient, factor))
  }, Array.from({ length: many }, () => 0))
}

interface Grid {
  modules: QrCode
  /** The modules left for the codewords, in the order they take them. */
  free: [row: number, column: number][]
}

/** What every QR code of a version has wherever its text goes, and where that goes. */
function withFunctionPatterns(version: number): Grid {
  const size = 17 + 4 * version
  const taken: (boolean | undefined)[][] = Array.from({ length: size }, () => Array.from({ length: size }, () => undefined))
  const put = (row: number, column: number, dark: boolean) => {
    if (row >= 0 && row < size && column >= 0 && column < size) taken[row][column] = dark
  }

  // Where the error correction level, the mask and the version are written, once the mask is chosen.
  for (const [row, column] of [...formatPlaces(size).flat(), ...versionPlaces(version, size).flat()]) put(row, column, false)
  put(size - 8, 8, true)
  // Timing: one dark and one light, across and down.
  for (let at = 0; at < size; at++) {
    put(6, at, at % 2 === 0)
    put(at, 6, at % 2 === 0)
  }
  // Squares one in another, by how far a module is from their centre: the finders, with their light border, in
  // three corners, and the alignment patterns everywhere else their lines cross.
  const square = (row: number, column: number, reach: number, light: number[]) => {
    for (let down = -reach; down <= reach; down++) {
      for (let across = -reach; across <= reach; across++) {
        put(row + down, column + across, !light.includes(Math.max(Math.abs(down), Math.abs(across))))
      }
    }
  }
  const lines = alignmentLines(version, size)
  const last = size - 7
  for (const row of lines) {
    for (const column of lines) {
      const atFinder = (row === 6 && column === 6) || (row === 6 && column === last) || (row === last && column === 6)
      if (!atFinder) square(row, column, 2, [1])
    }
  }
  for (const [row, column] of [[3, 3], [3, size - 4], [size - 4, 3]]) square(row, column, 4, [2, 4])

  return { modules: taken.map((row) => row.map(Boolean)), free: freeModules(taken) }
}

/** The rows, and the columns, that the centres of the alignment patterns are on (annex E). */
function alignmentLines(version: number, size: number): number[] {
  if (version === 1) return []
  const many = Math.floor(version / 7) + 2
  // As far from each other as they can be, an even number of modules, but the first, which has what is left.
  const apart = 2 * Math.ceil((size - 13) / (2 * (many - 1)))
  return [6, ...Array.from({ length: many - 1 }, (_, at) => size - 7 - apart * (many - 2 - at))]
}

/** Two columns at a time from the right, up and down in turn, leaving out the column of the timing pattern. */
function freeModules(taken: (boolean | undefined)[][]): Grid['free'] {
  const size = taken.length
  const free: Grid['free'] = []
  let up = true
  for (let right = size - 1; right > 0; right -= 2) {
    if (right === 6) right--
    for (let at = 0; at < size; at++) {
      const row = up ? size - 1 - at : at
      for (const column of [right, right - 1]) if (taken[row][column] === undefined) free.push([row, column])
    }
    up = !up
  }
  return free
}

type Places = [row: number, column: number][]

/** The two places of the 15 bits of format information, each from the most significant bit. */
function formatPlaces(size: number): [Places, Places] {
  const around = [0, 1, 2, 3, 4, 5, 7, 8]
  return [
    [...around.map((at) => [8, at] as Places[number]), ...around.slice(0, 7).reverse().map((at) => [at, 8] as Places[number])],
    Array.from({ length: 15 }, (_, at) => (at < 7 ? [size - 1 - at, 8] : [8, size - 15 + at])),
  ]
}

/** The two places of the 18 bits of the version, from 7 on, each from the most significant bit. */
function versionPlaces(version: number, size: number): Places[] {
  if (version < 7) return []
  const place: Places = Array.from({ length: 18 }, (_, at) => [5 - Math.floor(at / 3), size - 9 - (at % 3)])
  return [place, place.map(([row, column]) => [column, row])]
}

/** `value` followed by the `many` check bits that `generator` leaves of it: a BCH code. */
function checked(value: number, many: number, generator: number): number {
  const width = 32 - Math.clz32(value)
  let left = value << many
  for (let bit = width + many - 1; bit >= many; bit--) if ((left >> bit) & 1) left ^= generator << (bit - many)
  return (value << many) | left
}

/** Level M, whose two bits are 00, and the mask, with their check bits and the pattern the standard adds. */
export const formatBits = (mask: number) => digits(checked(mask, 10, 0b10100110111) ^ 0b101010000010010, 15)
export const versionBits = (version: number) => digits(checked(version, 12, 0b1111100100101), 18)

/** Where each mask turns a module the other way (table 10). */
const masks: ((row: number, column: number) => boolean)[] = [
  (row, column) => (row + column) % 2 === 0,
  (row) => row % 2 === 0,
  (_, column) => column % 3 === 0,
  (row, column) => (row + column) % 3 === 0,
  (row, column) => (Math.floor(row / 2) + Math.floor(column / 3)) % 2 === 0,
  (row, column) => ((row * column) % 2) + ((row * column) % 3) === 0,
  (row, column) => (((row * column) % 2) + ((row * column) % 3)) % 2 === 0,
  (row, column) => (((row + column) % 2) + ((row * column) % 3)) % 2 === 0,
]

/** The codewords drawn with each mask, and of those the code that is the easiest to read. */
function masked({ modules, free }: Grid, bits: number[], version: number): QrCode {
  const size = modules.length
  const codes = masks.map((turns, mask) => {
    const code = modules.map((row) => [...row])
    // The few modules after the last codeword are light.
    free.forEach(([row, column], at) => { code[row][column] = (bits[at] === 1) !== turns(row, column) })
    const write = (places: Places[], value: number[]) => {
      for (const place of places) place.forEach(([row, column], at) => { code[row][column] = value[at] === 1 })
    }
    write(formatPlaces(size), formatBits(mask))
    write(versionPlaces(version, size), versionBits(version))
    return code
  })
  const penalties = codes.map(penalty)
  return codes[penalties.indexOf(Math.min(...penalties))]
}

/** How hard a code is to read: long runs, squares of one colour, what looks like a finder, one colour above the other. */
function penalty(code: QrCode): number {
  const size = code.length
  const columns = code.map((_, column) => code.map((row) => row[column]))
  let points = 0
  for (const line of [...code, ...columns]) {
    const text = line.map((dark) => (dark ? '1' : '0')).join('')
    for (const [run] of text.matchAll(/0{5,}|1{5,}/g)) points += run.length - 2
    // Overlapping ones count each: the light border of one may be that of the next.
    for (const _ of text.matchAll(/(?=10111010000|00001011101)/g)) points += 40
  }
  for (let row = 1; row < size; row++) {
    for (let column = 1; column < size; column++) {
      const dark = code[row][column]
      if (code[row - 1][column] === dark && code[row][column - 1] === dark && code[row - 1][column - 1] === dark) points += 3
    }
  }
  const dark = code.flat().filter(Boolean).length
  return points + 10 * Math.floor(Math.abs((20 * dark) / (size * size) - 10))
}
