import { describe, expect, it } from 'vitest'
import { tokenIn } from './linkToken'

describe('the token of a link sent by e-mail', () => {
  it.each(['#/new-password/', '#/sign-in/'] as const)('is what follows %s', (route) => {
    expect(tokenIn(route, `${route}Ab3-_x`)).toBe('Ab3-_x')
  })

  it.each(['', '#', '#/new-password', '#/new-password/', '#/tickets', '#/sign-in/Ab3-_x', '/new-password/Ab3-_x'])(
    'of a new password is not in %j', (hash) => {
      expect(tokenIn('#/new-password/', hash)).toBeNull()
    })
})
