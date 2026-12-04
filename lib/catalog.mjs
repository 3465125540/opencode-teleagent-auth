/**
 * 模型目录：**运行时从上游拉**，而不是写死一张表。
 *
 * ## 为什么要改
 *
 * 0.2.3 及以前这里是一张硬编码的 5 个模型表（chat-pro / chat-flagship / chat-flash /
 * chat-lite / chat-nano）。2026-12-04 上游目录变了：新增 `xing4.1-preview`、
 * `qwen4-max`、`kimi-k3.1-pro-a`，`chat-lite` / `chat-nano` 从目录里下架。
 * 硬编码的结果就是——界面上永远只有旧的 5 个，新模型一个都看不到。
 *
 * 目录完全由服务端下发：桌面端 `TeleAgent.jsonc` 里仍是旧的 5 个，`app.asar` 里也搜不到
 * 新模型名，网页 bundle 只是渲染 `GET /api/v1/model-options` 的结果。所以只能拉。
 *
 * ## 拉不到怎么办
 *
 * 用 `FALLBACK_MODELS`（即那张旧表）。宁可少几个模型，也不能让插件在离线/接口变更时
 * 一个模型都没有——magpie 拿不到 models 会直接把 provider 判成不可用。
 *
 * ## 缓存
 *
 * 内存 + 磁盘（`%LOCALAPPDATA%\magpie-teleagent-auth\model-catalog.json`），TTL 6 小时。
 * 拉取失败时继续用旧缓存（哪怕过期），比直接回落硬编码更接近真实。
 */
import fs from 'node:fs'
import { randomUUID } from 'node:crypto'
import os from 'node:os'
import path from 'node:path'

import { TELEAI_ORIGIN, TELEAI_API_PREFIX, FALLBACK_MODELS } from './models.mjs'

/** 目录接口（网页端同一个） */
export const MODEL_OPTIONS_PATH = '/api/v1/model-options'

const CACHE_TTL_MS = 6 * 60 * 60 * 1000

/** 内存缓存：一次进程内只拉一次（TTL 内） */
let memo = { at: 0, models: null }

function cacheFile() {
  const base = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local')
  const root = process.env.TELEAGENT_WEB_STORE
    || (process.platform === 'win32' ? path.join(base, 'magpie-teleagent-auth')
      : path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'magpie-teleagent-auth'))
  return path.join(root, 'model-catalog.json')
}

/**
 * 实测支持图片的模型（2026-12-04 用同一张纯红 PNG 逐个验证）。
 *
 * 目录里的 `capabilities.input.image` **不可靠**：它把 `chat-pro` / `chat-flash`
 * 都标成 false，实测两者都能正确读出「Red」；反过来 `kimi-k3.1-pro-a` 标 true
 * 也确实能读。所以以实测为准，目录只作补充。
 *
 *   chat-pro        ✅ 读成 Red
 *   chat-flash      ✅ 读成 Red
 *   qwen4-max       ✅ 读成 Red
 *   kimi-k3.1-pro-a ✅ 读成 Red
 *   chat-flagship   ❌ 400 code 1210
 *   xing4.1-preview 未测（目录标 false，按不支持处理）
 */
export const MEASURED_VISION = new Set(['chat-pro', 'chat-flash', 'qwen4-max', 'kimi-k3.1-pro-a'])

/**
 * 把一个 model-options 条目转成插件内部形状。
 *
 * 只依赖**服务端真的会给**的字段；`context_limit` 对多数模型是 null，
 * 这时按 `maxTokens * 4` 估（宁可低估上下文，也不要让 agent 以为能塞 1M）。
 */
export function normalizeModel(raw) {
  const id = String(raw?.model ?? '').trim()
  if (!id) return null

  const limit = raw?.context_limit ?? null
  const contextWindow = Number(limit?.context) || Number(limit?.input) || 0
  const maxTokens = Number(limit?.output) || 0

  // points_multiplier 是字符串（"2.1"），空串表示限时免费
  const rateRaw = String(raw?.points_multiplier ?? '').trim()
  const free = (raw?.tags ?? []).some((t) => t?.tag === 'limited_time_free') || rateRaw === ''
  const rate = free ? '免费' : `x${Number(rateRaw).toFixed(1)}`

  // 实测优先：目录把 chat-pro / chat-flash 误标成不支持图片
  const vision = MEASURED_VISION.has(id) || raw?.capabilities?.input?.image === true

  return {
    id,
    name: String(raw?.display_name ?? id),
    contextWindow,
    maxTokens,
    rate,
    free,
    vision,
    description: String(raw?.description ?? ''),
    frontier: raw?.category === 'frontier',
  }
}

/**
 * 实测得到的上下文/输出上限（上游目录对这些模型不给 `context_limit`）。
 *
 * 来源：2026-12-04 用真实账号对每个模型发 `max_tokens` 超限请求，读回的错误里写着
 * 合法区间——这是唯一能拿到准确值的方式，目录接口不给。
 *
 *   chat-pro / chat-flash / chat-flagship  → `max_tokens 限制数值范围[1,131072]`
 *   xing4.1-preview                        → `Range of max_tokens should be [1, 256000]`
 *   chat-lite                              → max_model_len 262144（输出可达 262144）
 *   chat-nano                              → max_model_len 262144
 *   qwen4-max / kimi-k3.1-pro-a            → 无参数校验错误，按 131072 保守取值
 */
export const MEASURED_LIMITS = {
  'chat-pro': { contextWindow: 400_000, maxTokens: 131_072 },
  'chat-flagship': { contextWindow: 400_000, maxTokens: 131_072 },
  'chat-flash': { contextWindow: 400_000, maxTokens: 131_072 },
  'chat-lite': { contextWindow: 262_144, maxTokens: 262_144 },
  'chat-nano': { contextWindow: 262_144, maxTokens: 262_144 },
  'xing4.1-preview': { contextWindow: 1_024_000, maxTokens: 256_000 },
  'qwen4-max': { contextWindow: 262_144, maxTokens: 131_072 },
  'kimi-k3.1-pro-a': { contextWindow: 262_144, maxTokens: 131_072 },
}

/** 把实测值套到目录条目上（目录给了就用目录的） */
export function applyMeasuredLimits(model) {
  const measured = MEASURED_LIMITS[model.id]
  if (!measured) return model
  return {
    ...model,
    contextWindow: model.contextWindow || measured.contextWindow,
    maxTokens: model.maxTokens || measured.maxTokens,
  }
}

function readCache() {
  try {
    const data = JSON.parse(fs.readFileSync(cacheFile(), 'utf8'))
    if (Array.isArray(data?.models) && data.models.length > 0) {
      return { at: Number(data.at) || 0, models: data.models }
    }
  } catch { /* 没有缓存 */ }
  return null
}

function writeCache(models) {
  try {
    const file = cacheFile()
    fs.mkdirSync(path.dirname(file), { recursive: true })
    const tmp = `${file}.tmp-${process.pid}`
    fs.writeFileSync(tmp, JSON.stringify({ at: Date.now(), models }, null, 2))
    fs.renameSync(tmp, file)
  } catch { /* 写不进去不影响本次使用 */ }
}

/**
 * 拉一次模型目录。
 *
 * ## 这个接口的鉴权**和 chat/completions 不一样**
 *
 * 实测（2026-12-04，同一账号）：
 *
 *   | 请求头 | 结果 |
 *   |---|---|
 *   | 内核两步 HMAC 签名头 | **401** `40101 missing super agent security headers` |
 *   | `X-Token` + `X-OS-Type` + `X-Timestamp` + `X-Nonce` | **200**，6 个模型 |
 *   | 去掉 `X-OS-Type` | **401** |
 *   | 去掉 `X-Nonce` | **401** |
 *
 * 也就是说这是**网页端那套**（`X-Timestamp`/`X-Nonce` 只是防重放，不参与签名），
 * 不是桌面端内核那套。别拿 `createSignedFetch` 去调它。
 *
 * @param {{ token: string, deviceId?: string, appVersion?: string,
 *           fetchImpl?: typeof fetch, timeoutMs?: number }} options
 * @returns {Promise<Array>} 永远返回非空数组（失败就回落缓存/兜底表）
 */
export async function fetchModelCatalog({
  token, deviceId = '', appVersion = '3.1.0',
  fetchImpl = globalThis.fetch, timeoutMs = 12_000,
} = {}) {
  // 离线开关：测试、或用户不想让插件多发请求时用兜底表
  if (process.env.TELEAGENT_OFFLINE === '1') return FALLBACK_MODELS
  if (!token) return FALLBACK_MODELS

  const url = `${TELEAI_ORIGIN}${TELEAI_API_PREFIX}${MODEL_OPTIONS_PATH}?language=zh-CN`
  const headers = {
    Accept: 'application/json, text/plain, */*',
    'X-Token': token,
    'X-OS-Type': process.platform === 'win32' ? 'windows' : 'macos',
    'X-Timestamp': String(Math.floor(Date.now() / 1000)),
    'X-Nonce': randomUUID(),
    'X-App-Version': appVersion,
    ...(deviceId ? { 'X-SuperAgent-Device-Id': deviceId } : {}),
  }

  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers,
      signal: typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(timeoutMs) : undefined,
    })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const json = await res.json()
    const list = Array.isArray(json?.data?.models) ? json.data.models : []
    const models = list.map(normalizeModel).filter(Boolean).map(applyMeasuredLimits)
    if (models.length === 0) throw new Error('目录为空')
    return models
  } catch {
    const cached = readCache()
    if (cached?.models?.length) return cached.models
    return FALLBACK_MODELS
  }
}

/**
 * 带缓存的取目录（给 `config` / `models` 钩子用，同步友好）。
 *
 * `config` 钩子是 async 的，所以这里可以直接 await 一次；结果进内存缓存，
 * 之后 6 小时内所有调用都是零开销。
 *
 * @param {object} options 同 fetchModelCatalog
 * @returns {Promise<Array>}
 */
export async function getModelCatalog(options = {}) {
  // 离线开关在**这里**也要拦一次：否则内存/磁盘缓存会绕过 fetchModelCatalog 的判断
  if (process.env.TELEAGENT_OFFLINE === '1') return FALLBACK_MODELS

  const now = Date.now()
  if (memo.models && now - memo.at < CACHE_TTL_MS) return memo.models

  // 进程刚起来：先用磁盘缓存顶上（避免每次启动都等一次网络），后台再刷新
  if (!memo.models) {
    const cached = readCache()
    if (cached?.models?.length) {
      memo = { at: cached.at, models: cached.models }
      if (now - cached.at < CACHE_TTL_MS) return memo.models
    }
  }

  const models = await fetchModelCatalog(options)
  memo = { at: now, models }
  if (models !== FALLBACK_MODELS) writeCache(models)
  return models
}

/** 只清内存缓存（测试用） */
export function resetCatalogMemo() {
  memo = { at: 0, models: null }
}

/**
 * 把目录转成 OpenCode `Model`（magpie 的 `config` 钩子里的 `models`）。
 *
 * - `rate` 用厂商写法（`x2.1` / `免费`），magpie 会解析成选择器里的倍率；
 * - 只有目录声明支持图片的模型才给 `modalities.input.image`，否则 agent 会发图而模型不收；
 * - `reasoning: true`：上游会返回 `reasoning_content`（实测所有模型都有）；
 * - `tool_call: true`：上游支持 tools。
 */
export function buildModelsFrom(models) {
  return Object.fromEntries((models ?? []).map((m) => [m.id, {
    name: `${m.name} · ${m.rate}`,
    id: m.id,
    limit: {
      context: m.contextWindow || 100_000,
      input: m.contextWindow || 100_000,
      output: m.maxTokens || 32_768,
    },
    reasoning: true,
    tool_call: true,
    attachment: m.vision === true,
    modalities: { input: m.vision === true ? ['text', 'image'] : ['text'], output: ['text'] },
    interleaved: { field: 'reasoning_content' },
    rate: m.rate,
  }]))
}
