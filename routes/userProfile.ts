/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { AllHtmlEntities as Entities } from 'html-entities'
import config from 'config'
import fs from 'node:fs/promises'

import * as challengeUtils from '../lib/challengeUtils'
import { themes } from '../views/themes/themes'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'

const entities = new Entities()

function favicon () {
  return utils.extractFilename(config.get('application.favicon'))
}

function safeEval (code: string): any {
  let pos = 0

  function peekChar (): string | null {
    return pos < code.length ? code[pos] : null
  }

  function consumeChar (): string | null {
    return pos < code.length ? code[pos++] : null
  }

  interface Token {
    type: 'STRING' | 'NUMBER' | 'PLUS' | 'LPAREN' | 'RPAREN'
    value: any
  }

  function tokenize (): Token[] {
    const tokens: Token[] = []
    while (pos < code.length) {
      const char = peekChar()
      if (char === null) break

      if (/\s/.test(char)) {
        consumeChar()
        continue
      }

      if (char === '+') {
        consumeChar()
        tokens.push({ type: 'PLUS', value: '+' })
        continue
      }

      if (char === '(') {
        consumeChar()
        tokens.push({ type: 'LPAREN', value: '(' })
        continue
      }

      if (char === ')') {
        consumeChar()
        tokens.push({ type: 'RPAREN', value: ')' })
        continue
      }

      if (char === "'" || char === '"' || char === '`') {
        const quote = consumeChar()
        if (quote === null) break
        let val = ''
        let escaped = false
        let closed = false
        while (pos < code.length) {
          const c = consumeChar()
          if (escaped) {
            if (c === 'n') val += '\n'
            else if (c === 't') val += '\t'
            else if (c === 'r') val += '\r'
            else if (c === '\\') val += '\\'
            else if (c === quote) val += quote
            else if (c !== null) val += c
            escaped = false
          } else if (c === '\\') {
            escaped = true
          } else if (c === quote) {
            closed = true
            break
          } else {
            if (c !== null) val += c
          }
        }
        if (!closed) {
          throw new Error('Unclosed string literal')
        }
        tokens.push({ type: 'STRING', value: val })
        continue
      }

      if (/\d/.test(char)) {
        let valStr = ''
        while (pos < code.length) {
          const nextC = peekChar()
          if (nextC !== null && (/\d/.test(nextC) || nextC === '.')) {
            const consumed = consumeChar()
            if (consumed !== null) {
              valStr += consumed
            }
          } else {
            break
          }
        }
        const num = parseFloat(valStr)
        if (isNaN(num)) {
          throw new Error('Invalid number: ' + valStr)
        }
        tokens.push({ type: 'NUMBER', value: num })
        continue
      }

      throw new Error('Unexpected character: ' + char)
    }
    return tokens
  }

  const tokens = tokenize()

  let tokenPos = 0

  function peekToken (): Token | null {
    return tokenPos < tokens.length ? tokens[tokenPos] : null
  }

  function consumeToken (): Token | null {
    return tokenPos < tokens.length ? tokens[tokenPos++] : null
  }

  function parsePrimary (): any {
    const token = peekToken()
    if (!token) {
      throw new Error('Unexpected end of expression')
    }

    if (token.type === 'STRING' || token.type === 'NUMBER') {
      consumeToken()
      return token.value
    }

    if (token.type === 'LPAREN') {
      consumeToken()
      const val = parseExpr()
      const next = consumeToken()
      if (!next || next.type !== 'RPAREN') {
        throw new Error('Expected )')
      }
      return val
    }

    throw new Error('Unexpected token: ' + token.type)
  }

  function parseExpr (): any {
    let val = parsePrimary()
    while (true) {
      const next = peekToken()
      if (next && next.type === 'PLUS') {
        consumeToken()
        const right = parsePrimary()
        val = val + right
      } else {
        break
      }
    }
    return val
  }

  const result = parseExpr()
  if (tokenPos < tokens.length) {
    throw new Error('Unexpected extra tokens')
  }
  return result
}

export function getUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    let template: string
    try {
      template = await fs.readFile('views/userProfile.pug', { encoding: 'utf-8' })
    } catch (err) {
      next(err)
      return
    }

    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress)); return
    }

    let user: UserModel | null
    try {
      user = await UserModel.findByPk(loggedInUser.data.id)
    } catch (error) {
      next(error)
      return
    }

    if (!user) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    let username = user.username

    if (username?.match(/#{(.*)}/) !== null && utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
      req.app.locals.abused_ssti_bug = true
      const code = username?.substring(2, username.length - 1)
      try {
        if (!code) {
          throw new Error('Username is null')
        }
        username = safeEval(code)
      } catch (err) {
        username = '\\\\' + username
      }
    } else {
      username = '\\\\' + username
    }

    const themeKey = config.get<string>('application.theme') as keyof typeof themes
    const theme = themes[themeKey] || themes['bluegrey-lightgreen']

    if (username) {
      template = template.replace(/_username_/g, username)
    }
    template = template.replace(/_emailHash_/g, security.hash(user?.email))
    template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
    template = template.replace(/_favicon_/g, favicon())
    template = template.replace(/_bgColor_/g, theme.bgColor)
    template = template.replace(/_textColor_/g, theme.textColor)
    template = template.replace(/_navColor_/g, theme.navColor)
    template = template.replace(/_primLight_/g, theme.primLight)
    template = template.replace(/_primDark_/g, theme.primDark)
    template = template.replace(/_logo_/g, utils.extractFilename(config.get('application.logo')))

    try {
      const pug = (await import('pug')).default
      const fn = pug.compile(template)
      const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`

      challengeUtils.solveIf(challenges.usernameXssChallenge, () => {
        return username && user?.profileImage.match(/;[ ]*script-src(.)*'unsafe-inline'/g) !== null && utils.contains(username, '<script>alert(`xss`)</script>')
      })

      res.set({
        'Content-Security-Policy': CSP
      })

      res.send(fn(user))
    } catch (err) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}
