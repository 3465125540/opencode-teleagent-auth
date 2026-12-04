/**
 * 网页登录（lib/web-login.mjs）的离线单测。
 *
 * 不读真实浏览器、不连真实上游、不写真实凭据目录：
 *   - cookie 解析 / host hash 剥离 是纯函数；
 *   - 库读取用**合成的 SQLite**（与 portal 的测试同思路，明文 value 列，不涉及 DPAPI）；
 *   - 会话存储用 `TELEAGENT_WEB_STORE` 指到临时目录。
 *
 * DPAPI 真解密由 test/windows-crypto.test.mjs 覆盖，这里只验证「格式与流程」。
 */
import { describe, it, expect, beforeEach, afterEach } from 'bun:test'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'

import {
  parseClaims,
  pickCookies,
  isTeleaiHost,
  stripHostHash,
  webKey,
  isWebKey,
  userIdFromWebKey,
  validateCookie,
  saveWebSession,
  loadWebSession,
  listWebSessions,
  removeWebSession,
  readCookiesFromDb,
} from '../lib/web-login.mjs'

let dir = ''
const OFFSET = {
  userId: '2018121835796299776',
}

function jwt(claims) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url')
  const body = Buffer.from(JSON.stringify(claims)).toString('base64url')
  return `${header}.${body}.${'a'.repeat(43)}`
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'te-web-login-'))
  process.env.TELEAGENT_WEB_STORE = path.join(dir, 'store')
})

afterEach(() => {
  delete process.env.TELEAGENT_WEB_STORE
  try { fs.rmSync(dir, { recursive: true, force: true }) } catch { /* ignore */ }
})

describe('账号 key', () => {
  it('web: 前缀可以往返', () => {
    const key = webKey(OFFSET.userId)
    expect(key).toBe(`web:${OFFSET.userId}`)
    expect(isWebKey(key)).toBe(true)
    expect(userIdFromWebKey(key)).toBe(OFFSET.userId)
  })

  it('桌面端的 scope 不会被当成网页账号', () => {
    expect(isWebKey('v1_public_2018121835796299776')).toBe(false)
    expect(userIdFromWebKey('v1_public_2018121835796299776')).toBe('')
  })
})

describe('cookie 解析', () => {
  it('大小写与多余字段不影响取值，只挑两个目标 cookie', () => {
    const out = pickCookies([
      { name: 'operationToken', value: 'A' },
      { name: 'operToken', value: 'B' },
      { name: 'sensorsdata', value: 'C' },
      { name: 'operationToken', value: '' },
    ])
    expect(out).toEqual({ operationToken: 'A', operToken: 'B' })
  })

  it('只认 teleai 的域名', () => {
    expect(isTeleaiHost('agent.teleai.com.cn')).toBe(true)
    expect(isTeleaiHost('.teleai.com.cn')).toBe(true)
    expect(isTeleaiHost('evil-teleai.com.cn')).toBe(false)
    expect(isTeleaiHost('example.com')).toBe(false)
  })

  it('schema >= 24 时剥掉 SHA256(host_key) 前缀', () => {
    const host = '.teleai.com.cn'
    const hash = crypto.createHash('sha256').update(host).digest()
    const plain = Buffer.concat([hash, Buffer.from('token-value')])
    expect(stripHostHash(plain, host, 24).toString()).toBe('token-value')
  })

  it('host hash 对不上时返回 null（不把错位明文当 token）', () => {
    const plain = Buffer.concat([Buffer.alloc(32, 7), Buffer.from('token-value')])
    expect(stripHostHash(plain, '.teleai.com.cn', 24)).toBeNull()
  })

  it('schema < 24 原样返回', () => {
    const plain = Buffer.from('plain-token')
    expect(stripHostHash(plain, '.teleai.com.cn', 20).toString()).toBe('plain-token')
  })
})

describe('JWT 声明', () => {
  it('能读出 userId / accountName / exp', () => {
    const token = `Em9xR4:${jwt({ userId: OFFSET.userId, accountName: 'ycxc1688', exp: 1798857474 })}`
    const claims = parseClaims(token)
    expect(claims.userId).toBe(OFFSET.userId)
    expect(claims.accountName).toBe('ycxc1688')
    expect(claims.exp).toBe(1798857474)
  })

  it('不是 JWT 时返回 null', () => {
    expect(parseClaims('not-a-token')).toBeNull()
    expect(parseClaims('')).toBeNull()
  })
})

describe('原生 cookie 库读取（合成库）', () => {
  it('明文 value 列可以直接读出来', () => {
    const db = path.join(dir, 'Cookies')
    fs.writeFileSync(db, '')
    const rows = [
      { name: 'operationToken', value: 'T', host_key: '.teleai.com.cn', encrypted_hex: '', schema_version: '24' },
      { name: 'operToken', value: 'O', host_key: '.teleai.com.cn', encrypted_hex: '', schema_version: '24' },
      { name: 'operationToken', value: 'X', host_key: 'example.com', encrypted_hex: '', schema_version: '24' },
    ]
    const got = readCookiesFromDb(db, { run: () => rows, platform: 'win32' })
    expect(got.operationToken).toBe('T')
    expect(got.operToken).toBe('O')
  })

  it('没有 operationToken 时返回 null', () => {
    const db = path.join(dir, 'Cookies2')
    fs.writeFileSync(db, '')
    const got = readCookiesFromDb(db, { run: () => [], platform: 'win32' })
    expect(got).toBeNull()
  })

  it('库不存在时返回 null，不抛', () => {
    expect(readCookiesFromDb(path.join(dir, 'nope'))).toBeNull()
  })
})

describe('会话存储', () => {
  it('保存后能读回，token 不以明文落盘', () => {
    const token = `Em9xR4:${jwt({ userId: OFFSET.userId, accountName: 'ycxc1688', exp: Date.now() + 86400000 })}`
    saveWebSession({
      userId: OFFSET.userId,
      operationToken: token,
      operToken: 'oper-123',
      accountName: 'ycxc1688',
      expiresAt: Date.now() + 86400000,
    })
    const back = loadWebSession(OFFSET.userId)
    expect(back.operationToken).toBe(token)
    expect(back.operToken).toBe('oper-123')

    const raw = fs.readFileSync(path.join(dir, 'store', 'web-session.json'), 'utf8')
    expect(raw.includes(token)).toBe(false)
    expect(raw.includes('oper-123')).toBe(false)
  })

  it('过期会话读不出来', () => {
    saveWebSession({
      userId: 'u1',
      operationToken: `Em9xR4:${jwt({ userId: 'u1', exp: 1 })}`,
      expiresAt: Date.now() - 1000,
    })
    expect(loadWebSession('u1')).toBeNull()
  })

  it('列账号时不带 token', () => {
    saveWebSession({ userId: 'u2', operationToken: 'x', accountName: 'who', expiresAt: Date.now() + 1000 })
    const list = listWebSessions()
    expect(list.map((x) => x.userId)).toContain('u2')
    expect(JSON.stringify(list).includes('"x"')).toBe(false)
  })

  it('删除后不再存在', () => {
    saveWebSession({ userId: 'u3', operationToken: 'y', expiresAt: Date.now() + 1000 })
    removeWebSession('u3')
    expect(loadWebSession('u3')).toBeNull()
  })
})

describe('token 校验（注入 fetch，不联网）', () => {
  it('portal 返回 200 时带出账号与套餐', async () => {
    const token = `Em9xR4:${jwt({ userId: OFFSET.userId, accountName: 'ycxc1688', exp: Date.now() + 86400000 })}`
    const fetchImpl = async () => new Response(JSON.stringify({
      code: 200,
      data: { plan_display_name: '免费版', current_points_balance: '4598.02' },
    }), { status: 200, headers: { 'Content-Type': 'application/json' } })

    const r = await validateCookie({ operationToken: token, operToken: 'o', fetchImpl })
    expect(r.ok).toBe(true)
    expect(r.userId).toBe(OFFSET.userId)
    expect(r.accountName).toBe('ycxc1688')
    expect(r.planName).toBe('免费版')
  })

  it('portal 非 200 时报错而不是当成功', async () => {
    const token = `Em9xR4:${jwt({ userId: OFFSET.userId, exp: Date.now() + 1000 })}`
    const fetchImpl = async () => new Response(JSON.stringify({ code: 4001, msg: '登录失效' }), { status: 200 })
    const r = await validateCookie({ operationToken: token, fetchImpl })
    expect(r.ok).toBe(false)
  })

  it('不是 JWT 直接失败', async () => {
    const r = await validateCookie({ operationToken: 'garbage' })
    expect(r.ok).toBe(false)
  })
})
