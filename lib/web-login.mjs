/**
 * 网页登录：从浏览器的登录态里取 `operationToken`，转成一个可用的 TeleAgent 账号。
 *
 * ## 为什么需要它
 *
 * 桌面端 `app-auth/token.json` 里的 JWT 约 30 天过期，而且**没有 refresh token**。
 * 到期后原方法只能让用户回桌面端重新登录。网页端（`agent.teleai.com.cn`）的登录态
 * 是另一套 cookie，同一个账号、同样的 JWT 形态，有效期独立——桌面端过期时它往往还活着。
 *
 * ## 取 cookie 的四个来源（任一成功即停）
 *
 *   ① 调用方给的 profile 目录（登录方法里的可选项）
 *   ② 已经开着调试端口的浏览器（`Network.getCookies`，不碰磁盘）
 *   ③ 已知 profile 的 cookie 库（浏览器没在跑时才能读，被占用就跳过）
 *   ④ 拉起一个独立的 Edge/Chrome（专用 profile + 随机端口），用户在窗口里登录
 *
 * ## 为什么不用 `Documents and Settings` 那套
 *
 * cookie 库是 Chromium 的 SQLite，Windows 上是 `v10` = nonce(12) + AES-256-GCM + tag，
 * 密钥在**该 profile 的** `Local State` 里（DPAPI 包着）。所以 ①②③ 三条路最终都归到
 * `decryptWindowsBuffer({ dataRoot: <user-data 根> })`，和读桌面端凭据是同一套代码。
 *
 * ## 存哪里
 *
 * `%LOCALAPPDATA%\magpie-teleagent-auth\web-session.json`。token 与 operToken 用 DPAPI
 * 加密后存（非 Windows 退化成本地 key + AES-256-GCM），文件权限 600。
 * **不写日志、不进 magpie 账号 metadata**。
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { createRequire } from 'node:module'

import { decryptWindowsBuffer, protectWindowsBuffer } from './windows-crypto.mjs'
import { PORTAL_BASE, fetchUserCenter } from './portal.mjs'

const require = createRequire(import.meta.url)

/** 网页端登录页（与桌面端同一个账号体系） */
export const WEB_LOGIN_URL = 'https://agent.teleai.com.cn/teleagent'
export const WEB_ORIGIN = 'https://agent.teleai.com.cn'

/** 调试点候选：19233 是仓库里 checkin 脚本用的，其余是通用端口 */
export const DEBUG_PORTS = [19233, 9222, 9223, 9224, 9225]

const COOKIE_NAMES = ['operationToken', 'operToken']
const COOKIE_HOSTS = ['agent.teleai.com.cn', '.agent.teleai.com.cn', '.teleai.com.cn', 'teleai.com.cn']
const MAX_BYTES = 2 * 1024 * 1024

const noop = () => {}

// ---------------------------------------------------------------- 账号 key

/** magpie 里的账号 key：`web:<userId>`；桌面端仍是 `<scope>` */
export function webKey(userId) {
  return `web:${userId}`
}

export function isWebKey(key) {
  return typeof key === 'string' && key.startsWith('web:')
}

export function userIdFromWebKey(key) {
  return isWebKey(key) ? key.slice(4) : ''
}

// ---------------------------------------------------------------- 纯函数

/** 解析 JWT 声明（不验签，只读 exp / accountId / accountName） */
export function parseClaims(token) {
  const raw = String(token ?? '').trim().replace(/^"|"$/g, '')
  const jwt = raw.includes(':') ? raw.slice(raw.indexOf(':') + 1) : raw
  const part = jwt.split('.')[1]
  if (!part) return null
  try {
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'))
  } catch {
    return null
  }
}

/** 把 `name=value; name2=value2` 里我们要的两个 cookie 挑出来（大小写不敏感） */
export function pickCookies(pairs) {
  const out = {}
  for (const { name, value } of pairs ?? []) {
    if (!COOKIE_NAMES.includes(name)) continue
    if (typeof value !== 'string' || value.length === 0) continue
    out[name] = value
  }
  return out
}

/** host_key 是否属于 teleai（cookie 库里的域名匹配） */
export function isTeleaiHost(hostKey) {
  return COOKIE_HOSTS.includes(String(hostKey ?? ''))
}

/**
 * Chromium schema >= 24 在明文前放了 `SHA256(host_key)`。
 * 校验通过才剥掉，避免把一段错位的明文当 token。
 */
export function stripHostHash(plain, hostKey, schemaVersion) {
  const version = Number(schemaVersion)
  if (!Number.isInteger(version) || version < 24) return plain
  const expected = crypto.createHash('sha256').update(String(hostKey ?? '')).digest()
  if (plain.length < expected.length) return null
  if (!crypto.timingSafeEqual(plain.subarray(0, expected.length), expected)) return null
  return plain.subarray(expected.length)
}

// ---------------------------------------------------------------- SQLite

function builtinSQLite() {
  if (process.versions.bun) return { Database: require('bun:sqlite').Database, bun: true }
  try {
    const sqlite = require('node:sqlite')
    return { Database: sqlite.Database ?? sqlite.DatabaseSync, bun: false }
  } catch (error) {
    if (error?.code === 'ERR_UNKNOWN_BUILTIN_MODULE' || error?.code === 'ERR_MODULE_NOT_FOUND') return null
    throw error
  }
}

function runQuery({ dbPath, sql }) {
  const sqlite = builtinSQLite()
  if (sqlite) {
    const db = new sqlite.Database(dbPath, sqlite.bun ? { readonly: true, create: false } : { readOnly: true })
    try {
      return (sqlite.bun ? db.query(sql) : db.prepare(sql)).all()
    } finally {
      if (sqlite.bun) db.close(true)
      else db.close()
    }
  }
  const out = execFileSync('sqlite3', ['-readonly', '-json', dbPath, sql], {
    encoding: 'utf8',
    timeout: 10000,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  return out.trim() ? JSON.parse(out) : []
}

const COOKIE_SQL = `SELECT name, value, host_key, hex(encrypted_value) AS encrypted_hex,
  (SELECT value FROM meta WHERE key = 'version') AS schema_version
  FROM cookies WHERE name IN ('operationToken', 'operToken')`

/**
 * 从一个 cookie 库里读 token。库被浏览器占用时复制会失败——**返回 null 而不是硬抢**。
 *
 * @param {string} dbPath
 * @param {{ dataRoot?: string, run?: Function, platform?: string }} [options]
 * @returns {{ operationToken: string, operToken: string, source: string } | null}
 */
export function readCookiesFromDb(dbPath, { dataRoot, run = runQuery, platform = process.platform } = {}) {
  if (typeof dbPath !== 'string' || !dbPath) return null
  try {
    if (!fs.existsSync(dbPath)) return null
  } catch { return null }

  let snapshot
  try {
    snapshot = fs.mkdtempSync(path.join(os.tmpdir(), 'magpie-ta-ck-'))
    const copy = path.join(snapshot, 'Cookies')
    fs.copyFileSync(dbPath, copy)
    try { fs.copyFileSync(`${dbPath}-wal`, `${copy}-wal`) } catch (error) {
      if (error?.code !== 'ENOENT') throw error
    }

    const rows = run({ dbPath: copy, sql: COOKIE_SQL })
    const found = {}
    for (const row of Array.isArray(rows) ? rows : []) {
      if (!COOKIE_NAMES.includes(row?.name)) continue
      if (!isTeleaiHost(row?.host_key)) continue

      const encryptedHex = typeof row.encrypted_hex === 'string' ? row.encrypted_hex : ''
      let value = typeof row.value === 'string' ? row.value : ''
      if (encryptedHex) {
        if (platform !== 'win32') continue // macOS 的 Chromium 用钥匙串，这里不猜
        const plain = decryptWindowsBuffer(Buffer.from(encryptedHex, 'hex'), { dataRoot })
        const stripped = stripHostHash(plain, row.host_key, row.schema_version)
        if (!stripped) continue
        value = stripped.toString('utf8')
      }
      if (value) found[row.name] = value
    }
    if (!found.operationToken) return null
    return { operationToken: found.operationToken, operToken: found.operToken ?? '', source: dbPath }
  } catch {
    return null
  } finally {
    if (snapshot) try { fs.rmSync(snapshot, { recursive: true, force: true }) } catch { /* 清不掉不影响结果 */ }
  }
}

// ---------------------------------------------------------------- 调试端口

/** 极简 CDP 会话：只用到 Network.getCookies */
function cdpConnect(wsUrl) {
  const WebSocketImpl = globalThis.WebSocket
  if (typeof WebSocketImpl !== 'function') return Promise.reject(new Error('当前运行时不支持 WebSocket'))
  return new Promise((resolve, reject) => {
    const socket = new WebSocketImpl(wsUrl)
    const pending = new Map()
    let nextId = 1
    const timer = setTimeout(() => { try { socket.close() } catch { /* ignore */ } reject(new Error('连调试端口超时')) }, 8000)

    socket.addEventListener('open', () => {
      clearTimeout(timer)
      resolve({
        send(method, params) {
          const id = nextId++
          return new Promise((ok, fail) => {
            pending.set(id, { ok, fail })
            socket.send(JSON.stringify({ id, method, params }))
            setTimeout(() => {
              if (!pending.has(id)) return
              pending.delete(id)
              fail(new Error(`${method} 超时`))
            }, 8000)
          })
        },
        close() { try { socket.close() } catch { /* ignore */ } },
      })
    })
    socket.addEventListener('message', (event) => {
      let msg
      try { msg = JSON.parse(String(event.data)) } catch { return }
      const slot = msg.id ? pending.get(msg.id) : undefined
      if (!slot) return
      pending.delete(msg.id)
      if (msg.error) slot.fail(new Error(msg.error.message ?? 'CDP 调用失败'))
      else slot.ok(msg.result)
    })
    socket.addEventListener('error', () => { clearTimeout(timer); reject(new Error('连不上调试端口')) })
  })
}

async function jsonOf(url, timeout = 1500) {
  const res = await fetch(url, { signal: AbortSignal.timeout(timeout) })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

/** 端口上是不是一个真浏览器（WorkBuddy 之类的 Electron 也开调试端口，别抓错） */
async function browserAt(port) {
  try {
    const info = await jsonOf(`http://127.0.0.1:${port}/json/version`, 1200)
    const name = String(info?.Browser ?? '')
    if (!/Chrome|Chromium|Edge|HeadlessChrome/i.test(name)) return null
    return { port, info }
  } catch {
    return null
  }
}

/**
 * 从已开着的调试端口读 cookie。
 * @returns {Promise<{operationToken:string, operToken:string, source:string} | null>}
 */
export async function readCookiesFromDebugPort(port) {
  const target = await browserAt(port)
  if (!target) return null
  let wsUrl = target.info?.webSocketDebuggerUrl
  try {
    const list = await jsonOf(`http://127.0.0.1:${port}/json/list`)
    const page = Array.isArray(list) ? list.find((t) => t?.type === 'page' && t?.webSocketDebuggerUrl) : null
    if (page) wsUrl = page.webSocketDebuggerUrl
  } catch { /* 用浏览器级连接兜底 */ }
  if (!wsUrl) return null

  const session = await cdpConnect(wsUrl)
  try {
    const result = await session.send('Network.getCookies', { urls: [WEB_ORIGIN + '/', WEB_ORIGIN + '/teleagent'] })
    const list = Array.isArray(result?.cookies) ? result.cookies : []
    const picked = pickCookies(list)
    if (!picked.operationToken) return null
    return { operationToken: picked.operationToken, operToken: picked.operToken ?? '', source: `cdp:${port}` }
  } finally {
    session.close()
  }
}

// ---------------------------------------------------------------- 浏览器 / profile

/** 各平台浏览器可执行文件候选 */
export function browserCandidates() {
  if (process.platform === 'win32') {
    const local = process.env.LOCALAPPDATA || ''
    const pf = process.env.ProgramFiles || 'C:\\Program Files'
    const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)'
    return [
      { name: 'Edge', path: `${pf86}\\Microsoft\\Edge\\Application\\msedge.exe` },
      { name: 'Edge', path: `${pf}\\Microsoft\\Edge\\Application\\msedge.exe` },
      { name: 'Chrome', path: `${pf}\\Google\\Chrome\\Application\\chrome.exe` },
      { name: 'Chrome', path: `${pf86}\\Google\\Chrome\\Application\\chrome.exe` },
      { name: 'Chrome', path: `${local}\\Google\\Chrome\\Application\\chrome.exe` },
    ]
  }
  if (process.platform === 'darwin') {
    return [
      { name: 'Chrome', path: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' },
      { name: 'Edge', path: '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge' },
    ]
  }
  return [
    { name: 'Chrome', path: '/usr/bin/google-chrome' },
    { name: 'Chromium', path: '/usr/bin/chromium' },
    { name: 'Edge', path: '/usr/bin/microsoft-edge' },
  ]
}

export function findBrowser() {
  return browserCandidates().find((c) => { try { return fs.existsSync(c.path) } catch { return false } }) ?? null
}

/** 本机已知的、可能存着 teleai 登录态的 profile（user-data 根 + 子 profile 名） */
export function knownProfiles() {
  const local = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local')
  const roots = []
  if (process.platform === 'win32') {
    roots.push(
      { root: path.join(local, 'teleagent-checkin', 'browser-profile'), profiles: ['Default'] },
      { root: path.join(local, 'Microsoft', 'Edge', 'User Data'), profiles: ['Default', 'Profile 1', 'Profile 2', 'Profile 3'] },
      { root: path.join(local, 'Google', 'Chrome', 'User Data'), profiles: ['Default', 'Profile 1', 'Profile 2', 'Profile 3'] },
    )
  } else if (process.platform === 'darwin') {
    const app = path.join(os.homedir(), 'Library', 'Application Support')
    roots.push(
      { root: path.join(app, 'Google', 'Chrome'), profiles: ['Default', 'Profile 1'] },
      { root: path.join(app, 'Microsoft Edge'), profiles: ['Default', 'Profile 1'] },
    )
  }
  return roots
}

/** 插件自己的登录用 profile（④ 拉起浏览器时用，长期保留以复用登录态） */
export function ownProfileRoot() {
  const base = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local')
  return path.join(base, 'magpie-teleagent-auth', 'browser-profile')
}

function cookieDbOf(profileRoot, profileName) {
  const dir = path.join(profileRoot, profileName)
  return [path.join(dir, 'Network', 'Cookies'), path.join(dir, 'Cookies')]
}

async function freePort() {
  const { createServer } = await import('node:net')
  return new Promise((resolve, reject) => {
    const server = createServer()
    server.unref()
    server.on('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address()
      server.close(() => resolve(port))
    })
  })
}

/** 拉起一个带调试端口、独立 profile 的浏览器（detached：不随插件进程退出而关） */
export async function launchLoginBrowser({ url = WEB_LOGIN_URL, profileDir = ownProfileRoot() } = {}) {
  const { spawn } = await import('node:child_process')
  const browser = findBrowser()
  if (!browser) throw new Error('没找到 Edge 或 Chrome；请先装一个，或改用「读取本机登录态」')
  const port = await freePort()
  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 })

  const child = spawn(browser.path, [
    `--remote-debugging-port=${port}`,
    '--remote-debugging-address=127.0.0.1',
    `--user-data-dir=${profileDir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    url,
  ], { detached: true, stdio: 'ignore' })
  child.unref()

  const close = async () => {
    if (process.platform === 'win32' && child.pid) {
      try {
        await new Promise((resolve) => {
          execFileSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' })
          resolve()
        })
      } catch { /* 进程可能已经退了 */ }
    }
    try { child.kill() } catch { /* ignore */ }
  }

  for (let i = 0; i < 60; i++) {
    if (await browserAt(port)) return { port, name: browser.name, close }
    await new Promise((r) => setTimeout(r, 400))
  }
  await close()
  throw new Error(`登录窗口打开了，但 ${browser.name} 的调试端口没起来（可能被已开着的同类浏览器接管）`)
}

// ---------------------------------------------------------------- 抓取编排

/**
 * 按 ①→④ 取一份可用的 cookie。
 *
 * @param {{ profileDir?: string, ports?: number[], timeoutMs?: number,
 *           signal?: AbortSignal, log?: (s: string) => void }} [options]
 * @returns {Promise<{operationToken:string, operToken:string, source:string}>}
 */
export async function captureCookie({
  profileDir = '', ports = DEBUG_PORTS, timeoutMs = 5 * 60_000, signal, log = noop,
} = {}) {
  // ① 显式 profile：既可以是 user-data 根（含 Local State），也可以是某个子 profile
  if (profileDir) {
    const asRoot = path.dirname(profileDir)
    const candidates = [
      ...cookieDbOf(profileDir, '.'),
      ...cookieDbOf(profileDir, 'Default'),
    ]
    for (const [i, db] of candidates.entries()) {
      const got = readCookiesFromDb(db, { dataRoot: i === 0 ? profileDir : asRoot })
      if (got) return { ...got, source: `profile:${profileDir}` }
    }
    log('给定的 profile 里没有可用的 operationToken，继续自动探测')
  }

  // ② 已开的调试端口
  for (const port of ports) {
    try {
      const got = await readCookiesFromDebugPort(port)
      if (got) return got
    } catch { /* 这个端口不可用 */ }
  }

  // ③ 已知 profile 的 cookie 库（浏览器在跑时复制会失败，readCookiesFromDb 静默跳过）
  for (const { root, profiles } of knownProfiles()) {
    for (const name of profiles) {
      for (const db of cookieDbOf(root, name)) {
        const got = readCookiesFromDb(db, { dataRoot: root })
        if (got) return { ...got, source: `profile:${db}` }
      }
    }
  }

  // ④ 拉起浏览器让用户登录
  log('没有找到现成登录态，打开登录窗口')
  const launched = await launchLoginBrowser()
  let aborted = false
  let abortGraceUntil = 0
  try {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      if (signal?.aborted && !aborted) {
        aborted = true
        abortGraceUntil = Date.now() + 90_000 // 用户可能正在输验证码，别立刻掐
      }
      if (aborted && Date.now() > abortGraceUntil) break
      try {
        const got = await readCookiesFromDebugPort(launched.port)
        if (got) return got
      } catch { /* 还没登录 */ }
      await new Promise((r) => setTimeout(r, 2000))
    }
  } finally {
    await launched.close()
  }
  throw new Error(aborted
    ? '登录窗口已关闭：如果是误关，重试一次即可'
    : `${Math.round(timeoutMs / 60000)} 分钟内没检测到登录（窗口已关闭）。请在弹窗里完成登录后再试`)
}

// ---------------------------------------------------------------- 校验

/**
 * 用 portal 的 userCenter 验一次 token 是否真的能代表这个账号。
 * 不消耗积分、不发模型请求。
 *
 * @returns {Promise<{ok:boolean, userId?:string, accountName?:string, planName?:string,
 *                    balance?:number|null, expiresAt?:number, error?:string}>}
 */
export async function validateCookie({ operationToken, operToken = '', fetchImpl, baseUrl = PORTAL_BASE } = {}) {
  const claims = parseClaims(operationToken)
  if (!claims) return { ok: false, error: 'cookie 不是有效的 JWT' }
  const userId = String(claims.userId ?? claims.accountId ?? '')
  if (!userId) return { ok: false, error: 'cookie 里没有 userId' }

  const r = await fetchUserCenter(
    { userId, operationToken, operToken },
    { fetchImpl, baseUrl },
  )
  if (!r.ok) return { ok: false, error: r.error ?? '校验失败' }
  return {
    ok: true,
    userId,
    accountName: String(claims.accountName ?? claims.userName ?? userId),
    planName: r.planName ?? null,
    balance: r.balance ?? null,
    expiresAt: typeof claims.exp === 'number' ? claims.exp * 1000 : undefined,
  }
}

// ---------------------------------------------------------------- 会话存储

export function storeRoot() {
  if (process.env.TELEAGENT_WEB_STORE) return process.env.TELEAGENT_WEB_STORE
  if (process.platform === 'win32') {
    return path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'magpie-teleagent-auth')
  }
  return path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'magpie-teleagent-auth')
}

function storeFile() {
  return path.join(storeRoot(), 'web-session.json')
}

function keyFile() {
  return path.join(storeRoot(), 'store.key')
}

const SEAL_MAGIC = Buffer.from('TAWB1\0', 'binary')

function localKey() {
  try {
    const key = fs.readFileSync(keyFile())
    if (key.length === 32) return key
  } catch { /* 没生成过 */ }
  const key = crypto.randomBytes(32)
  fs.mkdirSync(storeRoot(), { recursive: true, mode: 0o700 })
  try {
    fs.writeFileSync(keyFile(), key, { mode: 0o600, flag: 'wx' })
  } catch (error) {
    if (error?.code !== 'EEXIST') throw error
    const existing = fs.readFileSync(keyFile())
    if (existing.length === 32) return existing
    throw new Error('保管 key 文件损坏，请删掉重试')
  }
  return key
}

/** 密文格式：Windows 直接用 DPAPI；其它平台 AES-256-GCM（magic|iv|tag|body） */
export function sealSecret(text) {
  const plain = Buffer.from(String(text ?? ''), 'utf8')
  if (process.platform === 'win32') return 'dpapi:' + protectWindowsBuffer(plain).toString('base64')
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', localKey(), iv)
  const body = Buffer.concat([cipher.update(plain), cipher.final()])
  return 'aes:' + Buffer.concat([SEAL_MAGIC, iv, cipher.getAuthTag(), body]).toString('base64')
}

export function openSecret(sealed) {
  const text = String(sealed ?? '')
  if (text.startsWith('dpapi:')) {
    return decryptWindowsBuffer(Buffer.from(text.slice(6), 'base64')).toString('utf8')
  }
  if (!text.startsWith('aes:')) throw new Error('未知的凭据格式')
  const raw = Buffer.from(text.slice(4), 'base64')
  if (raw.length < SEAL_MAGIC.length + 28 || !raw.subarray(0, SEAL_MAGIC.length).equals(SEAL_MAGIC)) {
    throw new Error('凭据文件损坏')
  }
  const iv = raw.subarray(SEAL_MAGIC.length, SEAL_MAGIC.length + 12)
  const tag = raw.subarray(SEAL_MAGIC.length + 12, SEAL_MAGIC.length + 28)
  const body = raw.subarray(SEAL_MAGIC.length + 28)
  const decipher = crypto.createDecipheriv('aes-256-gcm', localKey(), iv)
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8')
}

function readStore() {
  try {
    const data = JSON.parse(fs.readFileSync(storeFile(), 'utf8'))
    if (data && typeof data === 'object' && data.sessions && typeof data.sessions === 'object') return data
  } catch { /* 没有就当作空 */ }
  return { version: 1, sessions: {} }
}

function writeStore(data) {
  fs.mkdirSync(storeRoot(), { recursive: true, mode: 0o700 })
  const file = storeFile()
  const tmp = `${file}.tmp-${process.pid}`
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 })
  fs.renameSync(tmp, file)
  try { fs.chmodSync(file, 0o600) } catch { /* Windows 上无意义 */ }
}

/**
 * 保存一份网页登录态。
 * @param {{userId:string, operationToken:string, operToken?:string, accountName?:string,
 *          expiresAt?:number, installId?:string, deviceId?:string}} session
 */
export function saveWebSession(session) {
  const userId = String(session?.userId ?? '')
  if (!userId) throw new Error('保存登录态缺少 userId')
  const data = readStore()
  data.version = 1
  data.sessions[userId] = {
    token: sealSecret(session.operationToken),
    operToken: session.operToken ? sealSecret(session.operToken) : '',
    accountName: session.accountName ?? '',
    expiresAt: Number(session.expiresAt) || 0,
    installId: session.installId ?? '',
    deviceId: session.deviceId ?? '',
    savedAt: new Date().toISOString(),
  }
  writeStore(data)
  return userId
}

/** 读一份登录态；没有、损坏或已过期都返回 null */
export function loadWebSession(userId, { now = Date.now() } = {}) {
  const data = readStore()
  const row = data.sessions?.[String(userId ?? '')]
  if (!row) return null
  try {
    const operationToken = openSecret(row.token)
    const operToken = row.operToken ? openSecret(row.operToken) : ''
    if (!operationToken) return null
    if (Number(row.expiresAt) && Number(row.expiresAt) <= now) return null
    return {
      userId: String(userId),
      operationToken,
      operToken,
      accountName: row.accountName ?? '',
      expiresAt: Number(row.expiresAt) || 0,
      installId: row.installId ?? '',
      deviceId: row.deviceId ?? '',
    }
  } catch {
    return null
  }
}

/** 列出已保存的网页账号（只给 UI 显示，不含 token） */
export function listWebSessions() {
  const data = readStore()
  return Object.entries(data.sessions ?? {}).map(([userId, row]) => ({
    userId,
    accountName: row?.accountName ?? '',
    expiresAt: Number(row?.expiresAt) || 0,
    savedAt: row?.savedAt ?? '',
  }))
}

export function removeWebSession(userId) {
  const data = readStore()
  if (data.sessions?.[userId]) {
    delete data.sessions[userId]
    writeStore(data)
  }
}
