/**
 * 模型目录（lib/catalog.mjs）的离线单测。
 *
 * 不联网：`fetchModelCatalog` 用注入的 `fetchImpl`；缓存目录用
 * `TELEAGENT_WEB_STORE` 指到临时目录。
 */
import { describe, it, expect, beforeEach, afterEach } from 'bun:test'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import {
  normalizeModel,
  applyMeasuredLimits,
  fetchModelCatalog,
  getModelCatalog,
  resetCatalogMemo,
  MEASURED_LIMITS,
  MEASURED_VISION,
  MODEL_OPTIONS_PATH,
} from '../lib/catalog.mjs'
import { FALLBACK_MODELS, buildModels, visionOf } from '../lib/models.mjs'

let dir = ''

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'te-catalog-'))
  process.env.TELEAGENT_WEB_STORE = dir
  delete process.env.TELEAGENT_OFFLINE
  resetCatalogMemo()
})

afterEach(() => {
  delete process.env.TELEAGENT_WEB_STORE
  delete process.env.TELEAGENT_OFFLINE
  resetCatalogMemo()
  try { fs.rmSync(dir, { recursive: true, force: true }) } catch { /* ignore */ }
})

/** 上游真实返回的 6 个模型（2026-12-04 抓的字段） */
const UPSTREAM = {
  code: 0,
  data: {
    version: 'x',
    models: [
      { model: 'chat-pro', display_name: '智能', category: 'preset', points_multiplier: '0.6', context_limit: null, capabilities: { input: { image: false } }, tags: [{ tag: 'recommend' }] },
      { model: 'chat-flagship', display_name: '旗舰', category: 'preset', points_multiplier: '1.0', context_limit: null, capabilities: { input: { image: false } }, tags: [] },
      { model: 'chat-flash', display_name: '极速', category: 'preset', points_multiplier: '0.2', context_limit: null, capabilities: { input: { image: false } }, tags: [] },
      { model: 'xing4.1-preview', display_name: 'Xing4.1-Preview', category: 'frontier', points_multiplier: '', context_limit: { input: 896000, output: 128000, context: 1024000 }, capabilities: { input: { image: false } }, tags: [{ tag: 'limited_time_free' }] },
      { model: 'qwen4-max', display_name: 'Qwen4-Max', category: 'frontier', points_multiplier: '2.1', context_limit: null, capabilities: { input: { image: true } }, tags: [] },
      { model: 'kimi-k3.1-pro-a', display_name: 'Kimi K3.1 Pro', category: 'frontier', points_multiplier: '4.3', context_limit: null, capabilities: { input: { image: true } }, tags: [] },
    ],
  },
}

function respond(body, status = 200) {
  return async () => new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

describe('normalizeModel', () => {
  it('把上游字段转成内部形状', () => {
    const m = normalizeModel(UPSTREAM.data.models[4])
    expect(m.id).toBe('qwen4-max')
    expect(m.name).toBe('Qwen4-Max')
    expect(m.rate).toBe('x2.1')
    expect(m.free).toBe(false)
    expect(m.frontier).toBe(true)
  })

  it('限时免费（points_multiplier 空 + limited_time_free 标签）显示「免费」', () => {
    const m = normalizeModel(UPSTREAM.data.models[3])
    expect(m.rate).toBe('免费')
    expect(m.free).toBe(true)
  })

  it('没有 context_limit 时用实测值补', () => {
    const m = applyMeasuredLimits(normalizeModel(UPSTREAM.data.models[4]))
    expect(m.contextWindow).toBe(MEASURED_LIMITS['qwen4-max'].contextWindow)
    expect(m.maxTokens).toBe(MEASURED_LIMITS['qwen4-max'].maxTokens)
  })

  it('目录给了 context_limit 就用目录的', () => {
    const m = applyMeasuredLimits(normalizeModel(UPSTREAM.data.models[3]))
    expect(m.contextWindow).toBe(1_024_000)
    expect(m.maxTokens).toBe(128_000)
  })

  it('视觉以实测为准：目录说 false，实测支持就按支持', () => {
    // 目录把 chat-pro 标成 image:false，实测能读图
    const pro = normalizeModel(UPSTREAM.data.models[0])
    expect(MEASURED_VISION.has('chat-pro')).toBe(true)
    expect(pro.vision).toBe(true)
    // 目录标 true 且实测也支持的，仍然是 true
    expect(normalizeModel(UPSTREAM.data.models[4]).vision).toBe(true)
    // 两边都不支持
    expect(normalizeModel(UPSTREAM.data.models[1]).vision).toBe(false)
  })

  it('没有 model 字段时返回 null，不编一个出来', () => {
    expect(normalizeModel({})).toBeNull()
    expect(normalizeModel(null)).toBeNull()
  })
})

describe('fetchModelCatalog', () => {
  it('请求带上网页端那套头（X-OS-Type / X-Timestamp / X-Nonce）', async () => {
    let seen = null
    const fetchImpl = async (url, init) => {
      seen = { url, headers: init.headers }
      return new Response(JSON.stringify(UPSTREAM), { status: 200 })
    }
    await fetchModelCatalog({ token: 'tk', deviceId: 'd-1', fetchImpl })
    expect(seen.url).toContain(MODEL_OPTIONS_PATH)
    expect(seen.headers['X-Token']).toBe('tk')
    expect(seen.headers['X-OS-Type']).toBeTruthy()
    expect(seen.headers['X-Timestamp']).toMatch(/^\d+$/)
    expect(seen.headers['X-Nonce']).toBeTruthy()
  })

  it('拉到 6 个模型，顺序与上游一致', async () => {
    const models = await fetchModelCatalog({ token: 'tk', fetchImpl: respond(UPSTREAM) })
    expect(models.map((m) => m.id)).toEqual([
      'chat-pro', 'chat-flagship', 'chat-flash', 'xing4.1-preview', 'qwen4-max', 'kimi-k3.1-pro-a',
    ])
  })

  it('接口失败时回落兜底表（不让 provider 一个模型都没有）', async () => {
    const models = await fetchModelCatalog({ token: 'tk', fetchImpl: respond({ code: 500 }, 500) })
    expect(models).toBe(FALLBACK_MODELS)
  })

  it('目录为空也算失败，回落兜底表', async () => {
    const models = await fetchModelCatalog({ token: 'tk', fetchImpl: respond({ data: { models: [] } }) })
    expect(models).toBe(FALLBACK_MODELS)
  })

  it('没有 token 直接返回兜底表，不发请求', async () => {
    let called = false
    const models = await fetchModelCatalog({ token: '', fetchImpl: async () => { called = true; return new Response('{}') } })
    expect(models).toBe(FALLBACK_MODELS)
    expect(called).toBe(false)
  })

  it('TELEAGENT_OFFLINE=1 时不联网', async () => {
    process.env.TELEAGENT_OFFLINE = '1'
    let called = false
    const models = await fetchModelCatalog({ token: 'tk', fetchImpl: async () => { called = true; return new Response('{}') } })
    expect(models).toBe(FALLBACK_MODELS)
    expect(called).toBe(false)
  })
})

describe('getModelCatalog 缓存', () => {
  it('第二次调用不再发请求', async () => {
    let n = 0
    const fetchImpl = async () => { n += 1; return new Response(JSON.stringify(UPSTREAM), { status: 200 }) }
    await getModelCatalog({ token: 'tk', fetchImpl })
    await getModelCatalog({ token: 'tk', fetchImpl })
    expect(n).toBe(1)
  })

  it('写进磁盘缓存，新进程（清内存）也能直接用', async () => {
    await getModelCatalog({ token: 'tk', fetchImpl: respond(UPSTREAM) })
    const file = path.join(dir, 'model-catalog.json')
    expect(fs.existsSync(file)).toBe(true)
    const saved = JSON.parse(fs.readFileSync(file, 'utf8'))
    expect(saved.models).toHaveLength(6)

    resetCatalogMemo()
    let called = false
    const models = await getModelCatalog({
      token: 'tk',
      fetchImpl: async () => { called = true; return new Response('{}') },
    })
    expect(called).toBe(false)
    expect(models).toHaveLength(6)
  })
})

describe('buildModels 与目录结合', () => {
  it('目录条目转成 magpie 模型时带上倍率与图片能力', async () => {
    const models = await fetchModelCatalog({ token: 'tk', fetchImpl: respond(UPSTREAM) })
    const built = buildModels(models)
    expect(Object.keys(built)).toHaveLength(6)
    expect(built['qwen4-max'].rate).toBe('x2.1')
    expect(built['xing4.1-preview'].rate).toBe('免费')
    expect(built['qwen4-max'].modalities.input).toContain('image')
    expect(built['chat-flagship'].modalities.input).not.toContain('image')
    // 免费模型不要被写成 x0
    expect(built['xing4.1-preview'].rate).not.toBe('x0.0')
  })

  it('visionOf 跟着目录走（chat-lite 已下架，不该再被判为支持）', async () => {
    const models = await fetchModelCatalog({ token: 'tk', fetchImpl: respond(UPSTREAM) })
    expect(visionOf('qwen4-max', models)).toBe(true)
    expect(visionOf('chat-lite', models)).toBe(false)
  })
})
