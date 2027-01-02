import { describe, expect, it } from 'vitest'
import { passwordTokenIn } from './passwordLink'

describe('the token of a link to choose a new password', () => {
  it('is what follows the route', () => {
    expect(passwordTokenIn('#/new-password/Ab3-_x')).toBe('Ab3-_x')
  })

  it.each(['', '#', '#/new-password', '#/new-password/', '#/tickets', '#/sign-in/Ab3-_x', '/new-password/Ab3-_x'])(
    'is not in %j', (hash) => {
      expect(passwordTokenIn(hash)).toBeNull()
    })
})
