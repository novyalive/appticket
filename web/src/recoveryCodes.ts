// The recovery codes as an agent takes them away: copied, or saved in a file.

/** One code a line, under what they are and whose: `heading` lines, then the codes. */
export const recoveryCodesText = (heading: string[], codes: string[]): string =>
  [...heading, '', ...codes, ''].join('\n')
