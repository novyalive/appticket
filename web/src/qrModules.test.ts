// What is checked here comes from ISO/IEC 18004: its worked example, its tables and its published bits. The picture of
// a whole code was read by a decoder that is not this project's, and is kept as it was read.
import { expect, test } from 'vitest'
import { errorCorrection, formatBits, qrCode, versionBits } from './qrModules'

const hex = (codewords: number[]) => codewords.map((codeword) => codeword.toString(16).padStart(2, '0')).join(' ')
const size = (version: number) => 17 + 4 * version

test('the error correction of the worked example is the published one', () => {
  const data = [0x10, 0x20, 0x0c, 0x56, 0x61, 0x80, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11]
  expect(hex(errorCorrection(data, 10))).toBe('a5 24 d4 c1 ed 36 c7 87 2c 55')
})

test('the format and the version are written with the published bits', () => {
  expect(Array.from({ length: 8 }, (_, mask) => formatBits(mask).join(''))).toEqual([
    '101010000010010', '101000100100101', '101111001111100', '101101101001011',
    '100010111111001', '100000011001110', '100111110010111', '100101010100000',
  ])
  expect(versionBits(7).join('')).toBe('000111110010010100')
  expect(versionBits(20).join('')).toBe('010100100110100110')
})

/** How many bytes each version holds at level M, from 1 on. */
const capacities = [14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 331, 362, 412, 450, 504, 560, 624, 666]

test.each(capacities.map((bytes, at) => [at + 1, bytes]))('version %i holds its %i bytes, and no more', (version, bytes) => {
  expect(qrCode('a'.repeat(bytes))).toHaveLength(size(version))
  const longer = qrCode('a'.repeat(bytes + 1))
  if (version === capacities.length) expect(longer).toBeNull()
  else expect(longer).toHaveLength(size(version + 1))
})

test('a letter that takes several bytes counts for them', () => {
  expect(qrCode('à'.repeat(7))).toHaveLength(size(1))
  expect(qrCode('à'.repeat(8))).toHaveLength(size(2))
})

test('a code is drawn as the decoder read it', () => {
  expect(qrCode('HELLO')?.map((row) => row.map((dark) => (dark ? '#' : '.')).join(''))).toEqual(hello)
})

const hello = [
  '#######.##.#..#######',
  '#.....#..##.#.#.....#',
  '#.###.#..####.#.###.#',
  '#.###.#.#..#..#.###.#',
  '#.###.#.#...#.#.###.#',
  '#.....#.#.##..#.....#',
  '#######.#.#.#.#######',
  '........#####........',
  '#...#.######.#####..#',
  '...###..#.###..#.####',
  '#.##..#.#.##..###..#.',
  '###..#...#...##.#....',
  '..#.###..#..###...##.',
  '........###.###..#.##',
  '#######.##..##...#.#.',
  '#.....#....##..#...#.',
  '#.###.#.#..#..###.#.#',
  '#.###.#....##....#.##',
  '#.###.#..###..####...',
  '#.....#..#...##......',
  '#######.#...#####.#.#',
]
