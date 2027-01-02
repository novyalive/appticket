import { expect, test } from 'vitest'
import { isCodeOfApp, recoveryCodesText } from './recoveryCodes'

test('the codes are saved one a line, under whose they are', () => {
  expect(recoveryCodesText(['For ada@example.com', 'Each works once.'], ['AAAA-BBBB', 'CCCC-DDDD']))
    .toBe('For ada@example.com\nEach works once.\n\nAAAA-BBBB\nCCCC-DDDD\n')
})

test.each([
  ['123456', true], ['123 456', true], [' 123456 ', true],
  ['12345', false], ['1234567', false], ['ABCD-EFGH-JKLM-NPQR', false], ['222222-', false], ['', false],
])('whether %j is a code of the app: %s', (typed, is) => expect(isCodeOfApp(typed)).toBe(is))
