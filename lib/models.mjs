/**
 * 模型清单的**兜底值**与上游地址。
 *
 * 真正的目录由 `lib/catalog.mjs` 在运行时从 `GET /api/v1/model-options` 拉取。
 * 2026-12-04 上游目录变过（新增 xing4.1-preview / qwen4-max / kimi-k3.1-pro-a，
 * chat-lite / chat-nano 下架）——硬编码一张表就意味着新模型永远看不到。
 *
 * 本文件**不 import catalog.mjs**：依赖方向只有 catalog → models，
 * 反过来会让 `FALLBACK_MODELS` 在模块初始化时落进 TDZ。
 */
import { ACCEPTED_EFFORTS, DEFAULT_EFFORT } from './effort.mjs'

/**
 * 拉不到目录时用的模型表（顺序即选择器顺序）。
 *
 * `maxTokens` 是 2026-12-04 用真实账号发超限 `max_tokens` 请求、从上游错误里读回来的
 * 合法上限（`chat-*` 系列都是 `[1,131072]`），不是桌面端配置里的旧值。
 */
export const FALLBACK_MODELS = [
  { id: 'chat-pro', name: '智能', contextWindow: 400_000, maxTokens: 131_072, rate: 'x0.6', vision: true, free: false, frontier: false },
  { id: 'chat-flagship', name: '旗舰', contextWindow: 400_000, maxTokens: 131_072, rate: 'x1.0', vision: false, free: false, frontier: false },
  { id: 'chat-flash', name: '极速', contextWindow: 400_000, maxTokens: 131_072, rate: 'x0.2', vision: true, free: false, frontier: false },
]

/** 兼容旧引用名 */
export const MODELS = FALLBACK_MODELS

/** 上游接受的思考档位（唯一事实来源在 `lib/effort.mjs`，这里转出方便同文件使用） */
export const TELEAI_ACCEPTED_EFFORTS = ACCEPTED_EFFORTS
export const TELEAI_DEFAULT_EFFORT = DEFAULT_EFFORT

/** 支持图片输入的模型 id 集合（兜底表口径；运行时以目录为准） */
export const VISION_MODEL_IDS = MODELS.filter((m) => m.vision === true).map((m) => m.id)

/**
 * 某个模型 id 是否支持图片输入。
 *
 * 目录外的 id 一律按「不支持」处理：插件已经在 loader 里把未知 id 404 掉了，
 * 真走到内容块检查时，保守一点只会多拦一次，不会把图片发给一个不认识的模型。
 *
 * @param {string} modelId
 * @param {Array} [models] 当前目录（默认兜底表）
 */
export function visionOf(modelId, models = MODELS) {
  const found = (models ?? []).find((m) => m.id === String(modelId ?? ''))
  return found?.vision === true
}

/** 上游聊天网关（OpenAI 兼容；签名用的 pathname 含 `/superCowork/sapi` 前缀） */
export const TELEAI_ORIGIN = 'https://agent.teleai.com.cn'
export const TELEAI_API_PREFIX = '/superCowork/sapi'
export const TELEAI_CHAT_PATH = '/api/v1/chat/completions'
/** 模型 API 基地址（magpie 拼 `/chat/completions`，所以这里到 `/v1` 为止） */
export const TELEAI_BASE_URL = TELEAI_ORIGIN + TELEAI_API_PREFIX + '/api/v1'
/** 签名时使用的完整 pathname */
export const TELEAI_SIGNED_PATH = TELEAI_API_PREFIX + TELEAI_CHAT_PATH
export const TELEAI_ROUTE_TARGET = 'ops-gateway'

/**
 * 把模型清单转成 OpenCode `Model`（magpie 的 `config` 钩子里的 `models`）。
 *
 * - `rate` 用厂商写法（`x2.1` / `免费`），magpie 会解析成选择器里的倍率；
 * - 只有目录声明支持图片的模型才给 `modalities.input.image`，否则 agent 会发图而模型不收；
 * - `reasoning: true`：上游会返回 `reasoning_content`（实测各模型都有）；
 * - `tool_call: true`：上游支持 tools。
 */
export function buildModels(models = MODELS) {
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
