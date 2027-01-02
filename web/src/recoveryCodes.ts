// The recovery codes as an agent takes them away: copied, or saved in a file.

/** One code a line, under what they are and whose: `heading` lines, then the codes. */
export const recoveryCodesText = (heading: string[], codes: string[]): string =>
  [...heading, '', ...codes, ''].join('\n')

/** Whether what was typed is a code of an authenticator app, as the core tells it from a recovery code: six digits, however parted. */
export const isCodeOfApp = (typed: string): boolean => /^\d{6}$/.test(typed.replace(/\s/g, ''))
