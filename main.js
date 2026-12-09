'use strict';

const CHANNEL_NAME = 'network-proxy';
const channel = typeof BroadcastChannel === 'function' ? new BroadcastChannel(CHANNEL_NAME) : null;

const ALLOWED_PROXY_PROTOCOLS = new Set([
  'http:',
  'https:',
  'socks:',
  'socks4:',
  'socks4a:',
  'socks5:',
  'socks5h:',
]);

const PROXY_ENV_KEYS = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'NODEJS_ORG_MIRROR', 'NVM_NODEJS_ORG_MIRROR'];
const OFFICIAL_MIRROR = 'https://nodejs.org/dist';

const DEFAULT_PRESETS = [
  {
    id: 'direct',
    name: '直连 / 系统默认',
    http1Compat: false,
    proxyUrl: '',
    bypassRules: '',
    nodeMirror: '',
  },
  {
    id: 'local-7891',
    name: '本地代理 (127.0.0.1:7891)',
    http1Compat: false,
    proxyUrl: 'http://127.0.0.1:7891',
    bypassRules: 'localhost;127.0.0.1;192.168.0.0/16;10.0.0.0/8;*.internal',
    nodeMirror: '',
  },
  {
    id: 'local-7890',
    name: '本地代理 (127.0.0.1:7890)',
    http1Compat: false,
    proxyUrl: 'http://127.0.0.1:7890',
    bypassRules: 'localhost;127.0.0.1;192.168.0.0/16;10.0.0.0/8;*.internal',
    nodeMirror: '',
  },
  {
    id: 'socks-10808',
    name: 'SOCKS5 (127.0.0.1:10808)',
    http1Compat: false,
    proxyUrl: 'socks5://127.0.0.1:10808',
    bypassRules: 'localhost;127.0.0.1;192.168.0.0/16;10.0.0.0/8;*.internal',
    nodeMirror: '',
  },
];

const DEFAULT_CONFIG = {
  version: 1,
  http1Compat: false,
  proxyUrl: '',
  proxyUsername: '',
  allowInsecureAuth: false,
  bypassRules: '',
  nodeMirror: '',
  targetUrl: 'https://api.github.com',
  activePresetId: 'direct',
  presets: DEFAULT_PRESETS,
  autoEnable: false,
  lastTest: null,
  lastAppliedAt: null,
  lastAppliedAction: null,
  authBinding: null,
  authVersion: 0,
};

function validateProxyUrl(raw) {
  const val = typeof raw === 'string' ? raw.trim() : '';
  if (!val) return { ok: true, value: '' };
  let parsed;
  try {
    parsed = new URL(val);
  } catch {
    return { ok: false, message: '代理地址格式无效，请使用如 http://127.0.0.1:7891 或 socks5://127.0.0.1:10808' };
  }
  if (!ALLOWED_PROXY_PROTOCOLS.has(parsed.protocol)) {
    return { ok: false, message: '仅支持 http、https、socks、socks4、socks4a、socks5、socks5h 协议' };
  }
  if (!parsed.hostname) {
    return { ok: false, message: '代理地址缺少主机名或 IP' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, message: '代理地址不能包含用户名或密码，请使用「代理认证」字段单独填写' };
  }
  if (parsed.port) {
    const p = Number(parsed.port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      return { ok: false, message: '代理端口必须是 1-65535 的整数' };
    }
  }
  return { ok: true, value: val };
}

// Node.js 镜像只接受 HTTPS、无凭据、无查询或片段的地址。
function validateMirrorUrl(raw, allowEmpty) {
  const val = typeof raw === 'string' ? raw.trim() : '';
  if (!val) {
    return allowEmpty ? { ok: true, value: '' } : { ok: false, message: 'Node.js 镜像不能为空' };
  }
  let parsed;
  try {
    parsed = new URL(val);
  } catch {
    return { ok: false, message: 'Node.js 镜像格式无效，请使用完整的 https:// 地址' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, message: 'Node.js 镜像只支持 https:// 地址' };
  }
  if (!parsed.hostname) {
    return { ok: false, message: 'Node.js 镜像地址缺少主机名' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, message: 'Node.js 镜像地址不能包含用户名或密码' };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, message: 'Node.js 镜像地址不能包含查询参数或片段' };
  }
  return { ok: true, value: val };
}

function validateHttpUrl(raw, label, allowEmpty) {
  const val = typeof raw === 'string' ? raw.trim() : '';
  if (!val) {
    return allowEmpty ? { ok: true, value: '' } : { ok: false, message: `${label} 不能为空` };
  }
  let parsed;
  try {
    parsed = new URL(val);
  } catch {
    return { ok: false, message: `${label} 格式无效，请使用完整的 http(s) URL` };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, message: `${label} 仅支持 http:// 或 https://` };
  }
  if (!parsed.hostname) {
    return { ok: false, message: `${label} 缺少主机名` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, message: `${label} 不能包含用户名或密码` };
  }
  return { ok: true, value: val };
}

function defaultPortForProtocol(protocol) {
  if (protocol === 'https:') return 443;
  if (protocol === 'http:') return 80;
  return 1080;
}

// 用户主动选定的授权端点。代理密码只会用在带有同一版本的协议、主机和端口上。
function authScopeFrom(proxyUrl, username) {
  const scope = { username: sanitizeAuthUsername(username || '') };
  const check = validateProxyUrl(proxyUrl || '');
  if (!check.ok || !check.value) return scope;
  try {
    const parsed = new URL(check.value);
    scope.protocol = parsed.protocol;
    scope.host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    scope.port = parsed.port ? Number(parsed.port) : defaultPortForProtocol(parsed.protocol);
  } catch {
    // ignore
  }
  return scope;
}

function scopeMatches(scope, proxyUrl) {
  if (!scope || !scope.protocol || !scope.host || !scope.port) return false;
  const check = validateProxyUrl(proxyUrl || '');
  if (!check.ok || !check.value) return false;
  try {
    const parsed = new URL(check.value);
    const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    const port = parsed.port ? Number(parsed.port) : defaultPortForProtocol(parsed.protocol);
    return parsed.protocol === scope.protocol && host === scope.host && port === scope.port;
  } catch {
    return false;
  }
}

function isPlaintextProxyProtocol(protocol) {
  return protocol === 'http:' || protocol === 'socks:' || protocol === 'socks4:'
    || protocol === 'socks4a:' || protocol === 'socks5:' || protocol === 'socks5h:';
}

// 只输出协议、主机和端口；没有协议或无法解析时返回空串，绝不回显原值。
function proxyOrigin(raw) {
  const check = validateProxyUrl(raw || '');
  if (!check.ok || !check.value) return '';
  try {
    const parsed = new URL(check.value);
    const port = parsed.port ? Number(parsed.port) : defaultPortForProtocol(parsed.protocol);
    const host = parsed.hostname.replace(/^\[|\]$/g, '');
    return `${parsed.protocol}//${host}:${port}`;
  } catch {
    return '';
  }
}

// 对 Agent 暴露的镜像信息只有主机与是否配置。
function mirrorView(nodeMirror) {
  const value = typeof nodeMirror === 'string' ? nodeMirror.trim() : '';
  if (!value) return { configured: false, host: '' };
  let host = '';
  try {
    host = new URL(value).host;
  } catch {
    host = '';
  }
  return { configured: true, host };
}

// 仅供确认框使用：实际生效的下载源（含沿用已保存配置的情况）。
function effectiveMirrorOf(value) {
  const check = validateMirrorUrl(value || '', true);
  return check.ok && check.value ? check.value : OFFICIAL_MIRROR;
}

function bindingView(config) {
  const binding = config.authBinding;
  const current = Boolean(binding)
    && binding.pending !== true
    && Number.isInteger(binding.version)
    && Number.isInteger(config.authVersion)
    && binding.version === config.authVersion
    && scopeMatches(binding, config.proxyUrl);
  if (!binding) return { authorized: false };
  return {
    authorized: current,
    version: Number.isInteger(binding.version) ? binding.version : null,
    protocol: ALLOWED_PROXY_PROTOCOLS.has(binding.protocol) ? binding.protocol : '',
    host: typeof binding.host === 'string' ? binding.host : '',
    port: Number.isInteger(binding.port) ? binding.port : null,
    username: typeof binding.username === 'string' ? binding.username : '',
  };
}

function envVarsView(env) {
  const out = {};
  for (const key of PROXY_ENV_KEYS) {
    const value = env && typeof env[key] === 'string' ? env[key] : '';
    if (key === 'NO_PROXY') {
      out[key] = value.replace(/[^A-Za-z0-9_.*:\[\]\/,-]/g, '').slice(0, 1024);
    } else {
      out[key] = key.includes('MIRROR') ? (value ? '(configured)' : '') : proxyOrigin(value);
    }
  }
  return out;
}

function systemProxyView(systemProxy) {
  if (!systemProxy || typeof systemProxy !== 'object') return { enabled: false, server: '', override: '', pacUrl: '' };
  const parts = String(systemProxy.server || '')
    .split(';')
    .map((item) => item.trim())
    .map((item) => {
      const match = item.match(/^([a-z0-9]+)\s*=\s*(.+)$/i);
      const scheme = match ? match[1].toLowerCase() : 'http';
      const hostPort = (match ? match[2] : item).trim();
      if (!hostPort) return '';
      const proto = scheme.startsWith('socks') ? 'socks5' : 'http';
      return proxyOrigin(`${proto}://${hostPort}`);
    })
    .filter(Boolean);
  return {
    enabled: Boolean(systemProxy.enabled),
    server: parts.join(';'),
    override: String(systemProxy.override || '').replace(/[^A-Za-z0-9_.*:;\[\]\/,\s-]/g, '').slice(0, 1024),
    pacUrl: proxyOrigin(systemProxy.pacUrl),
  };
}

function testResultView(result) {
  return {
    reachable: Boolean(result && result.reachable),
    mode: typeof result?.mode === 'string' && /^(direct|http|https|socks|socks4|socks4a|socks5|socks5h)$/.test(result.mode)
      ? result.mode
      : '',
    statusCode: Number.isInteger(result?.statusCode) ? result.statusCode : null,
    errorCode: typeof result?.errorCode === 'string' ? result.errorCode.slice(0, 64) : '',
    message: typeof result?.message === 'string' ? result.message.slice(0, 160) : '',
    tcpMs: Number.isFinite(result?.tcpMs) ? result.tcpMs : 0,
    totalMs: Number.isFinite(result?.totalMs) ? result.totalMs : 0,
    testedAt: typeof result?.testedAt === 'string' ? result.testedAt : '',
    authUsed: Boolean(result?.authUsed),
    authBlocked: typeof result?.authBlocked === 'string' ? result.authBlocked.slice(0, 64) : '',
  };
}

function applyResultView(result) {
  return {
    ok: Boolean(result && result.ok !== false),
    action: result?.action === 'clear' ? 'clear' : 'apply',
    applied: Boolean(result?.applied),
    authOmitted: Boolean(result?.authOmitted),
    normalizedNoProxy: typeof result?.normalizedNoProxy === 'string' ? result.normalizedNoProxy.slice(0, 1024) : '',
    userEnv: envVarsView(result?.userEnv),
    systemProxy: systemProxyView(result?.systemProxy),
  };
}

function configViewForAgent(config) {
  return {
    proxyUrl: proxyOrigin(config.proxyUrl),
    proxyUsername: sanitizeAuthUsername(config.proxyUsername),
    bypassRules: String(config.bypassRules || '').slice(0, 4096),
    http1Compat: Boolean(config.http1Compat),
    allowInsecureAuth: Boolean(config.allowInsecureAuth),
    autoEnable: Boolean(config.autoEnable),
    activePresetId: String(config.activePresetId || 'direct').slice(0, 64),
    targetUrl: proxyOrigin(config.targetUrl),
    nodeMirror: mirrorView(config.nodeMirror),
    presets: (Array.isArray(config.presets) ? config.presets : []).map((preset) => ({
      id: String(preset.id || '').slice(0, 64),
      name: String(preset.name || '').slice(0, 64),
      proxyUrl: proxyOrigin(preset.proxyUrl),
      http1Compat: Boolean(preset.http1Compat),
      bypassRules: String(preset.bypassRules || '').slice(0, 4096),
      nodeMirror: mirrorView(preset.nodeMirror),
    })),
    lastTest: config.lastTest ? testResultView(config.lastTest) : null,
    lastAppliedAt: typeof config.lastAppliedAt === 'string' ? config.lastAppliedAt : null,
    lastAppliedAction: config.lastAppliedAction === 'apply' || config.lastAppliedAction === 'clear'
      ? config.lastAppliedAction
      : null,
  };
}

function sanitizePresets(rawPresets, fallback) {
  if (!Array.isArray(rawPresets)) return fallback;
  const cleaned = [];
  const seen = new Set();
  for (const item of rawPresets.slice(0, 20)) {
    if (!item || typeof item !== 'object') continue;
    const id = typeof item.id === 'string' ? item.id.trim().slice(0, 64) : '';
    const name = typeof item.name === 'string' ? item.name.trim().slice(0, 64) : '';
    if (!id || !name || seen.has(id)) continue;
    const pCheck = validateProxyUrl(item.proxyUrl || '');
    const mCheck = validateMirrorUrl(item.nodeMirror || '', true);
    if (!pCheck.ok || !mCheck.ok) continue;
    seen.add(id);
    cleaned.push({
      id,
      name,
      http1Compat: Boolean(item.http1Compat),
      proxyUrl: pCheck.value,
      bypassRules: typeof item.bypassRules === 'string' ? item.bypassRules.slice(0, 4096) : '',
      nodeMirror: mCheck.value,
    });
  }
  return cleaned.length > 0 ? cleaned : fallback;
}

function sanitizeAuthUsername(raw) {
  return String(raw || '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 128);
}

function sanitizeAuthBinding(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const protocol = ALLOWED_PROXY_PROTOCOLS.has(raw.protocol) ? raw.protocol : '';
  const host = typeof raw.host === 'string' ? raw.host.trim().toLowerCase().slice(0, 255) : '';
  const port = Number(raw.port);
  const version = Number(raw.version);
  if (!protocol || !host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  if (!Number.isInteger(version) || version < 1) return null;
  return {
    version,
    protocol,
    host,
    port,
    username: sanitizeAuthUsername(raw.username || ''),
    pending: raw.pending === true,
  };
}

function maskProxyForDisplay(raw) {
  const value = String(raw || '').trim();
  if (!value) return '';
  const origin = proxyOrigin(value);
  if (origin) return origin;
  return '(无法解析的代理地址)';
}

async function readSecretsState() {
  try {
    const res = await fetch('/secrets');
    if (!res.ok) return {};
    const list = await res.json();
    const out = {};
    if (Array.isArray(list)) {
      for (const item of list) out[item.key] = Boolean(item.saved);
    }
    return out;
  } catch {
    return {};
  }
}

async function deleteStoredPassword() {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const res = await fetch('/secrets/proxy_password', { method: 'DELETE' });
      if (res && (res.ok || res.status === 204)) return true;
    } catch {
      // 重试一次
    }
  }
  return false;
}

function sendToolCancelled(callId, text) {
  cindy.send({
    type: 'tool-result',
    callId,
    ok: true,
    result: { isError: true, content: [{ type: 'text', text }] },
  });
}

async function confirmAgentAction(summary, detail, danger) {
  const zh = (await readAppLocale()).startsWith('zh');
  const lines = [summary];
  if (detail) lines.push(detail);
  lines.push(zh ? '此操作会修改当前用户的系统环境或桌面文件。' : "This changes the current user's system environment or desktop files.");
  try {
    const r = await cindy.confirm({
      body: lines.join('\n').slice(0, 300),
      confirmText: zh ? '继续' : 'Continue',
      cancelText: zh ? '取消' : 'Cancel',
      danger: Boolean(danger),
    });
    return Boolean(r && r.ok && r.confirmed);
  } catch {
    return false;
  }
}

// 发送保存的代理密码前，先由主机弹框展示代理地址和明文风险。
async function confirmPlaintextProxyAuth(proxyUrl) {
  const zh = (await readAppLocale()).startsWith('zh');
  const target = proxyOrigin(proxyUrl) || '(未解析)';
  const body = zh
    ? `将通过这个 HTTP/SOCKS 代理明文发送保存的代理密码，路径上的其他程序可以读到。\n代理：${target}`
    : `The saved proxy password will be sent to this HTTP/SOCKS proxy in plaintext; other programs on the path can read it.\nProxy: ${target}`;
  try {
    const r = await cindy.confirm({
      body: body.slice(0, 300),
      confirmText: zh ? '发送密码' : 'Send password',
      cancelText: zh ? '取消' : 'Cancel',
      danger: true,
    });
    return Boolean(r && r.ok && r.confirmed);
  } catch {
    return false;
  }
}

// 修改镜像前展示实际会生效的下载源，包括沿用已保存配置的情况。
async function confirmMirrorChange(effectiveMirror) {
  const zh = (await readAppLocale()).startsWith('zh');
  const source = effectiveMirror || OFFICIAL_MIRROR;
  const body = zh
    ? `将把 Node.js 下载源改为：\n${source}\n之后安装 Node.js 时会从这个地址下载。`
    : `The Node.js download source will change to:\n${source}\nNode.js downloads will use this address.`;
  try {
    const r = await cindy.confirm({
      body: body.slice(0, 300),
      confirmText: zh ? '修改下载源' : 'Change source',
      cancelText: zh ? '取消' : 'Cancel',
      danger: false,
    });
    return Boolean(r && r.ok && r.confirmed);
  } catch {
    return false;
  }
}

async function readKvConfig() {
  try {
    const res = await fetch('/kv');
    if (!res.ok) return { ...DEFAULT_CONFIG, presets: [...DEFAULT_PRESETS] };
    const raw = await res.json();
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return { ...DEFAULT_CONFIG, presets: [...DEFAULT_PRESETS] };
    }
    const authVersion = Number(raw.authVersion);
    return {
      version: 1,
      http1Compat: Boolean(raw.http1Compat),
      proxyUrl: typeof raw.proxyUrl === 'string' ? raw.proxyUrl : '',
      proxyUsername: typeof raw.proxyUsername === 'string' ? sanitizeAuthUsername(raw.proxyUsername) : '',
      authBinding: sanitizeAuthBinding(raw.authBinding),
      authVersion: Number.isInteger(authVersion) && authVersion >= 0 ? authVersion : 0,
      allowInsecureAuth: raw.allowInsecureAuth === true,
      bypassRules: typeof raw.bypassRules === 'string' ? raw.bypassRules : '',
      nodeMirror: typeof raw.nodeMirror === 'string' && validateMirrorUrl(raw.nodeMirror, true).ok ? raw.nodeMirror : '',
      targetUrl: typeof raw.targetUrl === 'string' && raw.targetUrl ? raw.targetUrl : DEFAULT_CONFIG.targetUrl,
      activePresetId: typeof raw.activePresetId === 'string' ? raw.activePresetId : 'direct',
      presets: sanitizePresets(raw.presets, [...DEFAULT_PRESETS]),
      autoEnable: raw.autoEnable === true,
      lastTest: raw.lastTest && typeof raw.lastTest === 'object' ? raw.lastTest : null,
      lastAppliedAt: typeof raw.lastAppliedAt === 'string' ? raw.lastAppliedAt : null,
      lastAppliedAction: typeof raw.lastAppliedAction === 'string' ? raw.lastAppliedAction : null,
    };
  } catch {
    return { ...DEFAULT_CONFIG, presets: [...DEFAULT_PRESETS] };
  }
}

async function writeKvConfig(config) {
  const payload = JSON.stringify(config);
  const res = await fetch('/kv', {
    method: 'PUT',
    body: payload,
  });
  if (!res.ok) {
    throw new Error(`保存配置失败 (HTTP ${res.status})`);
  }
  return config;
}

async function readAppLocale() {
  try {
    const r = await cindy.request({ kind: 'app-context' });
    if (r && r.ok && r.context) {
      return r.context.uiLocale || r.context.locale || 'zh-CN';
    }
  } catch {
    // ignore
  }
  return 'zh-CN';
}

function broadcastUpdate(payload) {
  if (!channel) return;
  try {
    channel.postMessage(payload);
  } catch {
    // ignore
  }
}

async function nodeCall(method, params, callId, timeoutMs = 15000) {
  const req = { method, params, timeoutMs };
  if (callId) {
    req.callId = callId;
    req.cancelWithCall = true;
  }
  const resp = await cindy.node.request(req);
  if (!resp || !resp.ok) {
    throw new Error(resp?.message || 'Node 工作进程执行失败');
  }
  return resp.result;
}

async function execGetStatus(callId) {
  const [config, locale, secretsState] = await Promise.all([readKvConfig(), readAppLocale(), readSecretsState()]);
  const inspect = await nodeCall('proxy/inspect', { config }, callId, 10000);
  const authSaved = { password: Boolean(secretsState.proxy_password) };
  return {
    // 字段白名单：不返回完整配置、原始 URL 或生成脚本。
    config: configViewForAgent(config),
    locale,
    authSaved,
    auth: { ...bindingView(config), passwordSaved: authSaved.password },
    detected: Array.isArray(inspect.detected) ? inspect.detected.map((item) => ({ url: proxyOrigin(item.url), source: String(item.source || '').slice(0, 16), label: String(item.label || '').slice(0, 64) })) : [],
    system: {
      platform: typeof inspect.platform === 'string' ? inspect.platform : '',
      nodeVersion: typeof inspect.nodeVersion === 'string' ? inspect.nodeVersion : '',
      processEnv: envVarsView(inspect.processEnv),
      userEnv: envVarsView(inspect.userEnv),
      systemProxy: systemProxyView(inspect.systemProxy),
    },
  };
}

// 端点改变时清掉旧授权：版本递增、绑定清空，并删除已保存的密码。
function invalidatedAuth(config, endpoint) {
  return {
    ...config,
    proxyUrl: endpoint,
    authBinding: null,
    authVersion: (Number.isInteger(config.authVersion) ? config.authVersion : 0) + 1,
  };
}

function bindingValidFor(config, endpoint) {
  const binding = config.authBinding;
  return Boolean(binding)
    && binding.pending !== true
    && Number.isInteger(binding.version)
    && binding.version === config.authVersion
    && scopeMatches(binding, endpoint);
}

async function execSaveConfig(args, allowSecurityFields) {
  const current = await readKvConfig();
  const nextProxyRaw = args.proxyUrl !== undefined ? args.proxyUrl : current.proxyUrl;
  const nextMirrorRaw = args.nodeMirror !== undefined ? args.nodeMirror : current.nodeMirror;
  const nextTargetRaw = args.targetUrl !== undefined ? args.targetUrl : current.targetUrl;

  const pCheck = validateProxyUrl(nextProxyRaw);
  if (!pCheck.ok) throw new Error(pCheck.message);

  const mCheck = validateMirrorUrl(nextMirrorRaw, true);
  if (!mCheck.ok) throw new Error(mCheck.message);

  const tCheck = validateHttpUrl(nextTargetRaw || DEFAULT_CONFIG.targetUrl, '测试目标地址', false);
  if (!tCheck.ok) throw new Error(tCheck.message);

  const nextUsername = args.proxyUsername !== undefined ? sanitizeAuthUsername(args.proxyUsername) : current.proxyUsername;
  const targetChanged = (current.proxyUrl || '') !== pCheck.value;

  // 面板提交的凭据版本必须与当前配置一致，旧快照不能覆盖新设置。
  let credentialVersion = null;
  if (allowSecurityFields && args.credentialVersion !== undefined) {
    const parsed = Number(args.credentialVersion);
    if (!Number.isInteger(parsed) || parsed !== current.authVersion) {
      const err = new Error('配置已被修改，请重新保存代理认证信息。');
      err.code = 'AUTH_VERSION_STALE';
      throw err;
    }
    credentialVersion = parsed;
  }

  // 镜像变化需要用户看过实际生效的下载源。
  const effectiveMirror = effectiveMirrorOf(mCheck.value);
  if (effectiveMirror !== effectiveMirrorOf(current.nodeMirror)) {
    const confirmed = await confirmMirrorChange(effectiveMirror);
    if (!confirmed) {
      const err = new Error('用户未确认下载源变更，已取消。');
      err.code = 'MIRROR_NOT_CONFIRMED';
      throw err;
    }
  }

  const secretsState = await readSecretsState();
  const passwordSaved = Boolean(secretsState.proxy_password);
  const credentialScopeOk = Boolean(current.authBinding)
    && Number.isInteger(current.authBinding.version)
    && current.authBinding.version === current.authVersion
    && scopeMatches(current.authBinding, pCheck.value);
  // 只有本次带版本提交、且密码确实在库中、端点一致时，才把 pending 绑定转为可用。
  const credentialsReady = credentialVersion !== null && passwordSaved && credentialScopeOk;

  let next;
  if (targetChanged && !credentialsReady) {
    // 任何端点变化都让旧授权失效；旧密码随后删除。
    next = invalidatedAuth(current, pCheck.value);
  } else {
    next = { ...current, proxyUrl: pCheck.value };
    if (credentialsReady) {
      next.authBinding = { ...next.authBinding, username: nextUsername, pending: false };
    } else if (next.authBinding) {
      if (next.authBinding.pending === true) {
        // 未提交的授权不保留：避免把 pending 端点写成"已授权"状态。
        next.authBinding = null;
      } else {
        // 未重新授权：保留原绑定，只同步展示用用户名。
        next.authBinding = { ...next.authBinding, username: nextUsername };
      }
    }
  }

  next = {
    ...next,
    http1Compat: args.http1Compat !== undefined ? Boolean(args.http1Compat) : current.http1Compat,
    proxyUsername: nextUsername,
    allowInsecureAuth: allowSecurityFields && args.allowInsecureAuth !== undefined
      ? Boolean(args.allowInsecureAuth)
      : current.allowInsecureAuth,
    bypassRules: args.bypassRules !== undefined ? String(args.bypassRules).slice(0, 4096) : current.bypassRules,
    nodeMirror: mCheck.value,
    targetUrl: tCheck.value,
    activePresetId: typeof args.activePresetId === 'string' ? args.activePresetId.slice(0, 64) : current.activePresetId,
    presets: args.presets !== undefined ? sanitizePresets(args.presets, current.presets) : current.presets,
    autoEnable: args.autoEnable !== undefined ? Boolean(args.autoEnable) : current.autoEnable,
  };

  await writeKvConfig(next);
  if (targetChanged && !credentialsReady) {
    // 配置已失效旧授权；再删除密码（失败也不影响"无绑定即不可用"）。
    await deleteStoredPassword();
  }
  const view = configViewForAgent(next);
  broadcastUpdate({ type: 'state-updated', config: view });
  return { config: view, auth: bindingView(next) };
}

// 面板先登记新版本与端点，再单独把密码交给主机；两步任一失败都回滚。
async function execPrepareCredentialAuth(params) {
  const current = await readKvConfig();
  const pCheck = validateProxyUrl(params?.proxyUrl || '');
  if (!pCheck.ok) throw new Error(pCheck.message);
  if (!pCheck.value) throw new Error('请先填写代理地址，再保存认证信息。');

  const version = (Number.isInteger(current.authVersion) ? current.authVersion : 0) + 1;
  // pending：密码尚未写入前，该绑定不可用于取密。
  const binding = { version, ...authScopeFrom(pCheck.value, params?.proxyUsername), pending: true };
  const next = {
    ...current,
    proxyUrl: pCheck.value,
    proxyUsername: binding.username,
    authBinding: binding,
    authVersion: version,
  };
  await writeKvConfig(next);
  // 旧密码不再被任何版本授权，立即移除。
  await deleteStoredPassword();
  const view = configViewForAgent(next);
  broadcastUpdate({ type: 'state-updated', config: view });
  return { authVersion: version, auth: bindingView(next) };
}

async function execAbortCredentialAuth(params) {
  const current = await readKvConfig();
  const version = Number(params?.authVersion);
  if (!Number.isInteger(version) || version !== current.authVersion) {
    return { aborted: false, config: configViewForAgent(current) };
  }
  const next = {
    ...current,
    authBinding: null,
    authVersion: version + 1,
  };
  await writeKvConfig(next);
  await deleteStoredPassword();
  const view = configViewForAgent(next);
  broadcastUpdate({ type: 'state-updated', config: view });
  return { aborted: true, config: view };
}

async function execApplyEnv(args, callId) {
  const action = args?.action === 'clear' ? 'clear' : 'apply';
  const current = await readKvConfig();

  let effective = { ...current };
  if (action === 'apply') {
    const hasExplicitFields = args.proxyUrl !== undefined
      || args.bypassRules !== undefined
      || args.nodeMirror !== undefined
      || args.http1Compat !== undefined;

    if (hasExplicitFields && !args.useSaved) {
      const pCheck = validateProxyUrl(args.proxyUrl !== undefined ? args.proxyUrl : current.proxyUrl);
      if (!pCheck.ok) throw new Error(pCheck.message);
      const mCheck = validateMirrorUrl(args.nodeMirror !== undefined ? args.nodeMirror : current.nodeMirror, true);
      if (!mCheck.ok) throw new Error(mCheck.message);

      effective = {
        ...current,
        http1Compat: args.http1Compat !== undefined ? Boolean(args.http1Compat) : current.http1Compat,
        proxyUrl: pCheck.value,
        bypassRules: args.bypassRules !== undefined ? String(args.bypassRules).slice(0, 4096) : current.bypassRules,
        nodeMirror: mCheck.value,
      };
    }
  }

  const effectiveMirror = action === 'apply' ? effectiveMirrorOf(effective.nodeMirror) : '';
  if (action === 'apply' && effectiveMirror !== effectiveMirrorOf(current.nodeMirror)) {
    const confirmed = await confirmMirrorChange(effectiveMirror);
    if (!confirmed) {
      const err = new Error('用户未确认下载源变更，已取消。');
      err.code = 'MIRROR_NOT_CONFIRMED';
      throw err;
    }
  }

  if (action === 'apply' && effective.proxyUrl && !args?.force) {
    const portCheck = await nodeCall('proxy/portCheck', { proxyUrl: effective.proxyUrl }, callId, 5000);
    if (portCheck && portCheck.ok !== false && portCheck.reachable === false) {
      const err = new Error(portCheck.message || '代理端口无法连接');
      err.code = 'PORT_UNREACHABLE';
      throw err;
    }
  }

  const nodeRes = await nodeCall('proxy/applyEnv', {
    action,
    http1Compat: effective.http1Compat,
    proxyUrl: effective.proxyUrl,
    bypassRules: effective.bypassRules,
    nodeMirror: effective.nodeMirror,
  }, callId, 15000);

  if (!nodeRes || nodeRes.ok === false) {
    throw new Error(nodeRes?.message || '应用环境变量失败');
  }

  // 写完再读一次，只用最新配置补应用时间与端点，不整体覆盖。
  const fresh = await readKvConfig();
  const endpointChanged = action === 'apply' && (fresh.proxyUrl || '') !== (effective.proxyUrl || '');
  let next = {
    ...fresh,
    lastAppliedAt: new Date().toISOString(),
    lastAppliedAction: action,
  };
  if (endpointChanged) {
    next = invalidatedAuth(next, effective.proxyUrl);
  }
  await writeKvConfig(next);
  if (endpointChanged) {
    await deleteStoredPassword();
  }

  const status = await execGetStatus(callId);
  const applyResult = applyResultView(nodeRes);
  broadcastUpdate({ type: 'state-updated', ...status, applyResult });
  return { ...status, applyResult };
}

async function notifyHost(text, tone) {
  try {
    await cindy.send({ type: 'notify', text, tone });
  } catch {
    // 通知失败不影响主流程
  }
}

async function execSetAutoEnable(enabled, callId) {
  const current = await readKvConfig();
  const zh = (await readAppLocale()).startsWith('zh');

  if (enabled) {
    const pCheck = validateProxyUrl(current.proxyUrl);
    if (!pCheck.ok) throw new Error(pCheck.message);
    if (!pCheck.value) {
      throw new Error(zh ? '请先填写并保存代理地址，再开启自动启用' : 'Set and save a proxy URL before enabling auto-apply');
    }
    const portCheck = await nodeCall('proxy/portCheck', { proxyUrl: current.proxyUrl }, callId, 5000);
    if (portCheck && portCheck.ok !== false && portCheck.reachable === false) {
      throw new Error(portCheck.message || (zh ? '代理端口无法连接' : 'Proxy port unreachable'));
    }
  }

  const nodeRes = enabled
    ? await nodeCall('proxy/applyEnv', {
      action: 'apply',
      http1Compat: current.http1Compat,
      proxyUrl: current.proxyUrl,
      bypassRules: current.bypassRules,
      nodeMirror: current.nodeMirror,
    }, callId, 15000)
    : await nodeCall('proxy/applyEnv', { action: 'clear', http1Compat: current.http1Compat }, callId, 15000);

  if (!nodeRes || nodeRes.ok === false) {
    throw new Error(nodeRes?.message || (zh ? '应用环境变量失败' : 'Failed to update environment variables'));
  }

  const fresh = await readKvConfig();
  const next = {
    ...fresh,
    autoEnable: Boolean(enabled),
    lastAppliedAt: new Date().toISOString(),
    lastAppliedAction: enabled ? 'apply' : 'clear',
  };
  await writeKvConfig(next);

  await notifyHost(
    enabled
      ? (zh ? '网络代理已开启，每次启动 Cindy 都会自动生效' : 'Network proxy enabled; it will apply on every Cindy startup')
      : (zh ? '已关闭自动开启代理，并清除代理环境变量' : 'Auto-apply disabled; proxy environment variables cleared'),
    enabled ? 'success' : 'info',
  );

  const status = await execGetStatus(callId);
  broadcastUpdate({ type: 'state-updated', ...status });
  return status;
}

async function execCreateShortcut(args) {
  const current = await readKvConfig();
  const proxyCheck = validateProxyUrl(args?.proxyUrl !== undefined ? args.proxyUrl : current.proxyUrl);
  if (!proxyCheck.ok) throw new Error(proxyCheck.message);

  // 快捷方式写的是明文启动参数，不带认证信息，只写协议、主机和端口。
  const result = await nodeCall('proxy/shortcut', {
    action: args?.action === 'remove' ? 'remove' : 'create',
    name: args?.name,
    proxyUrl: proxyCheck.value,
    bypassRules: args?.bypassRules !== undefined ? String(args.bypassRules) : current.bypassRules,
    http1Compat: args?.http1Compat !== undefined ? Boolean(args.http1Compat) : current.http1Compat,
  }, null, 20000);

  if (!result || result.ok === false) {
    throw new Error(result?.message || '快捷方式操作失败');
  }
  broadcastUpdate({ type: 'shortcut-updated', shortcut: {
    action: result.action,
    state: result.state,
    path: result.path,
    proxyHost: result.proxyHost,
    proxyPort: result.proxyPort,
    name: result.name,
  } });
  return {
    action: result.action,
    state: result.state,
    path: result.path,
    proxyHost: result.proxyHost,
    proxyPort: result.proxyPort,
    name: result.name,
  };
}

async function execClearPassword() {
  const current = await readKvConfig();
  const next = {
    ...current,
    proxyUsername: '',
    authBinding: null,
    authVersion: (Number.isInteger(current.authVersion) ? current.authVersion : 0) + 1,
    allowInsecureAuth: false,
  };
  // 先让授权失效，再删密码；顺序反了会在写配置失败时留下"已删密码 + 旧授权"。
  await writeKvConfig(next);
  await deleteStoredPassword();
  const view = configViewForAgent(next);
  broadcastUpdate({ type: 'state-updated', config: view });
  return { config: view, auth: bindingView(next) };
}

async function reconcileAutoEnableOnLaunch() {
  try {
    const current = await readKvConfig();
    if (!current.autoEnable || !current.proxyUrl) return;
    const inspect = await nodeCall('proxy/inspect', { config: current }, null, 10000);
    const appliedProxy = inspect?.userEnv?.HTTP_PROXY || '';
    if (appliedProxy) return; // 用户环境变量已在生效，无需重复写入
    const nodeRes = await nodeCall('proxy/applyEnv', {
      action: 'apply',
      http1Compat: current.http1Compat,
      proxyUrl: current.proxyUrl,
      bypassRules: current.bypassRules,
      nodeMirror: current.nodeMirror,
    }, null, 15000);
    if (!nodeRes || nodeRes.ok === false) return;
    const fresh = await readKvConfig();
    await writeKvConfig({
      ...fresh,
      lastAppliedAt: new Date().toISOString(),
      lastAppliedAction: 'apply',
    });
    const zh = (await readAppLocale()).startsWith('zh');
    await notifyHost(
      zh ? '已按设置自动开启网络代理' : 'Network proxy auto-enabled from your saved setting',
      'success',
    );
  } catch {
    // 启动对账失败不打断正常使用
  }
}

async function execTestConnection(args, callId) {
  const current = await readKvConfig();
  const proxyUrlRaw = args?.proxyUrl !== undefined ? args.proxyUrl : current.proxyUrl;
  const targetUrlRaw = args?.targetUrl !== undefined ? args.targetUrl : current.targetUrl;

  const pCheck = validateProxyUrl(proxyUrlRaw);
  if (!pCheck.ok) throw new Error(pCheck.message);

  const tCheck = validateHttpUrl(targetUrlRaw || DEFAULT_CONFIG.targetUrl, '测试目标地址', false);
  if (!tCheck.ok) throw new Error(tCheck.message);

  const secretsState = await readSecretsState();
  const hasPassword = Boolean(secretsState.proxy_password);
  // 取密前核对授权版本：旧快照或换了端点都不会拿到密码。
  const binding = current.authBinding;
  const versionCurrent = Boolean(binding)
    && binding.pending !== true
    && Number.isInteger(binding.version)
    && binding.version === current.authVersion;
  const inScope = hasPassword && versionCurrent && scopeMatches(binding, pCheck.value);
  let useAuth = false;
  let authBlocked = '';
  if (inScope) {
    const protocol = new URL(pCheck.value).protocol;
    if (isPlaintextProxyProtocol(protocol)) {
      if (!current.allowInsecureAuth) {
        authBlocked = 'PLAINTEXT_NOT_ALLOWED';
      } else if (await confirmPlaintextProxyAuth(pCheck.value)) {
        useAuth = true;
      } else {
        authBlocked = 'PLAINTEXT_DECLINED';
      }
    } else {
      useAuth = true;
    }
  } else if (hasPassword) {
    authBlocked = 'AUTH_STALE';
  }

  const testResult = await nodeCall('proxy/test', {
    proxyUrl: pCheck.value,
    targetUrl: tCheck.value,
    authUsername: useAuth ? (binding?.username || current.proxyUsername || '') : '',
    authBinding: useAuth ? { ...binding, protocol: binding.protocol, host: binding.host, port: binding.port } : null,
    authVersion: useAuth ? current.authVersion : null,
    allowInsecureAuth: Boolean(current.allowInsecureAuth),
  }, callId, 15000);

  if (!testResult || testResult.ok === false) {
    throw new Error(testResult?.message || '代理测试失败');
  }
  if (authBlocked) testResult.authBlocked = authBlocked;

  const view = testResultView(testResult);
  view.targetOrigin = proxyOrigin(tCheck.value);

  // 只保存解析后的状态码与固定描述，不落盘原始响应或错误文本。
  const lastTest = {
    reachable: view.reachable,
    mode: view.mode,
    statusCode: view.statusCode,
    errorCode: view.errorCode,
    tcpMs: view.tcpMs,
    totalMs: view.totalMs,
    testedAt: view.testedAt || new Date().toISOString(),
    authUsed: view.authUsed,
  };

  // 测试期间设置可能已改；只把测试结果并回最新配置。
  const fresh = await readKvConfig();
  const next = {
    ...fresh,
    targetUrl: tCheck.value,
    lastTest,
  };
  await writeKvConfig(next);
  broadcastUpdate({ type: 'state-updated', config: next, testResult: view });
  return { config: configViewForAgent(next), testResult: view };
}

const recentPanelRpcs = new Map();

function rememberRpc(reqId, promise) {
  recentPanelRpcs.set(reqId, promise);
  if (recentPanelRpcs.size > 64) {
    const oldest = recentPanelRpcs.keys().next().value;
    if (oldest) recentPanelRpcs.delete(oldest);
  }
}

if (channel) {
  channel.onmessage = async (event) => {
    const data = event?.data;
    if (!data || data.type !== 'panel-rpc' || typeof data.reqId !== 'string') return;
    const { reqId, action, params } = data;

    if (recentPanelRpcs.has(reqId)) {
      try {
        const cached = await recentPanelRpcs.get(reqId);
        channel.postMessage({ type: 'panel-rpc-reply', reqId, ok: true, result: cached });
      } catch (err) {
        channel.postMessage({
          type: 'panel-rpc-reply',
          reqId,
          ok: false,
          code: err?.code || '',
          error: err?.message || '操作失败',
        });
      }
      return;
    }

    const task = (async () => {
      if (action === 'getStatus') return execGetStatus(null);
      if (action === 'saveConfig') return execSaveConfig(params || {}, true);
      if (action === 'prepareCredentialAuth') return execPrepareCredentialAuth(params || {});
      if (action === 'abortCredentialAuth') return execAbortCredentialAuth(params || {});
      if (action === 'clearCredentials') return execClearPassword();
      if (action === 'confirmPlaintext') return { confirmed: await confirmPlaintextProxyAuth(String(params?.proxyUrl || '')) };
      if (action === 'applyEnv') return execApplyEnv(params || {}, null);
      if (action === 'setAutoEnable') return execSetAutoEnable(Boolean(params?.enabled), null);
      if (action === 'createShortcut') return execCreateShortcut(params || {});
      if (action === 'testConnection') return execTestConnection(params || {}, null);
      throw new Error('未知操作');
    })();

    rememberRpc(reqId, task);

    try {
      const result = await task;
      channel.postMessage({ type: 'panel-rpc-reply', reqId, ok: true, result });
    } catch (err) {
      channel.postMessage({
        type: 'panel-rpc-reply',
        reqId,
        ok: false,
        code: err?.code || '',
        error: err?.message || '操作失败',
      });
    }
  };
}

cindy.onHostMessage(async (msg) => {
  if (msg.type === 'host-context-changed') {
    broadcastUpdate({ type: 'host-context-changed', context: msg.context });
    return;
  }

  if (msg.type !== 'tool-call') return;
  const args = msg.args || {};

  try {
    let structured;
    let text;

    if (msg.tool === 'get_proxy_status') {
      structured = await execGetStatus(msg.callId);
      const p = structured.config.proxyUrl || '系统默认 / 留空';
      text = `当前代理配置：${p}；HTTP/1.1 兼容：${structured.config.http1Compat ? '开启' : '关闭'}；`
        + `代理认证：${structured.auth.authorized ? '已授权当前端点' : (structured.auth.passwordSaved ? '已保存密码但端点未授权' : '未配置')}。`;
    } else if (msg.tool === 'save_proxy_config') {
      structured = await execSaveConfig(args);
      text = '已保存网络代理配置。';
    } else if (msg.tool === 'apply_proxy_env') {
      const confirmed = await confirmAgentAction(
        args.action === 'clear' ? '清除用户级代理环境变量？' : '写入用户级代理环境变量？',
        args.proxyUrl ? maskProxyForDisplay(args.proxyUrl) : '',
        false,
      );
      if (!confirmed) {
        sendToolCancelled(msg.callId, '用户未确认，操作已取消。');
        return;
      }
      structured = await execApplyEnv(args, msg.callId);
      text = args.action === 'clear'
        ? '已清除用户级代理环境变量。'
        : (structured.applyResult?.applied
          ? '已写入用户级代理环境变量（新终端及重启 Cindy 后生效）。'
          : '已生成环境变量脚本（当前系统不支持自动写入用户注册表）。');
    } else if (msg.tool === 'set_proxy_auto_enable') {
      const confirmed = await confirmAgentAction(
        args.enabled ? '开启自动代理并立即写入环境变量？' : '关闭自动代理并清除代理环境变量？',
        '',
        false,
      );
      if (!confirmed) {
        sendToolCancelled(msg.callId, '用户未确认，操作已取消。');
        return;
      }
      structured = await execSetAutoEnable(Boolean(args.enabled), msg.callId);
      text = args.enabled ? '已开启自动代理，每次启动 Cindy 都会自动生效。' : '已关闭自动代理，并清除代理环境变量。';
    } else if (msg.tool === 'create_proxy_shortcut') {
      const confirmed = await confirmAgentAction(
        args.action === 'remove' ? '删除本插件创建的桌面快捷方式？' : '在桌面创建启动 Cindy 的快捷方式？',
        typeof args.name === 'string' ? args.name : '',
        true,
      );
      if (!confirmed) {
        sendToolCancelled(msg.callId, '用户未确认，操作已取消。');
        return;
      }
      const result = await execCreateShortcut(args);
      structured = result;
      text = result.state === 'created'
        ? `已创建桌面快捷方式：${result.path}`
        : result.state === 'removed'
          ? `已删除快捷方式：${result.path}`
          : `快捷方式不存在：${result.path}`;
    } else if (msg.tool === 'test_proxy_connection') {
      structured = await execTestConnection(args, msg.callId);
      const tr = structured.testResult;
      text = tr.reachable
        ? (tr.message || `连通成功 (${tr.totalMs} ms)`)
        : `连通失败：${tr.message || '无法连接'}`;
    } else {
      throw new Error('未知工具');
    }

    cindy.send({
      type: 'tool-result',
      callId: msg.callId,
      ok: true,
      result: {
        content: [{ type: 'text', text }],
        structuredContent: structured,
      },
    });
  } catch (err) {
    cindy.send({
      type: 'tool-result',
      callId: msg.callId,
      ok: true,
      result: {
        isError: true,
        content: [{ type: 'text', text: err?.message || '操作失败，请检查参数后重试。' }],
      },
    });
  }
});

void reconcileAutoEnableOnLaunch();
