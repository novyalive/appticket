import { expect, test } from 'vitest'
import { recoveryCodesText } from './recoveryCodes'

test('the codes are saved one a line, under whose they are', () => {
  expect(recoveryCodesText(['For ada@example.com', 'Each works once.'], ['AAAA-BBBB', 'CCCC-DDDD']))
    .toBe('For ada@example.com\nEach works once.\n\nAAAA-BBBB\nCCCC-DDDD\n')
})
