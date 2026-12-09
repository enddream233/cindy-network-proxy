'use strict';

const readline = require('node:readline');
const net = require('node:net');
const tls = require('node:tls');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile, spawn } = require('node:child_process');

const IS_WIN = process.platform === 'win32';
const IS_MAC = process.platform === 'darwin';

const COMMON_PROXY_PORTS = [7891, 7890, 7897, 10808, 10809, 1080, 20171, 8889];
const SOCKS_STYLE_PORTS = new Set([1080, 10808, 10809]);

const ALLOWED_PROXY_PROTOCOLS = new Set([
  'http:',
  'https:',
  'socks:',
  'socks4:',
  'socks4a:',
  'socks5:',
  'socks5h:',
]);

const PROXY_ENV_GROUPS = [
  { canonical: 'HTTP_PROXY', aliases: ['http_proxy', 'HTTP_PROXY'] },
  { canonical: 'HTTPS_PROXY', aliases: ['https_proxy', 'HTTPS_PROXY'] },
  { canonical: 'ALL_PROXY', aliases: ['all_proxy', 'ALL_PROXY'] },
  { canonical: 'NO_PROXY', aliases: ['no_proxy', 'NO_PROXY'] },
  { canonical: 'NODEJS_ORG_MIRROR', aliases: ['NODEJS_ORG_MIRROR', 'nodejs_org_mirror'] },
  { canonical: 'NVM_NODEJS_ORG_MIRROR', aliases: ['NVM_NODEJS_ORG_MIRROR', 'nvm_nodejs_org_mirror'] },
];

function reply(message) {
  process.stdout.write(JSON.stringify(message) + '\n');
}

function maskUrl(raw) {
  if (!raw || typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) {
      parsed.username = '***';
      parsed.password = '';
    }
    return parsed.toString().replace(/\/$/, trimmed.endsWith('/') ? '/' : '');
  } catch {
    return trimmed
      .replace(/:\/\/([^:@/\s]+):([^@/\s]+)@/g, '://***@')
      .replace(/:\/\/([^:@/\s]+)@/g, '://***@');
  }
}

function maskUserinfoString(raw) {
  return String(raw || '')
    .replace(/\/\/[^@\s]+@/g, '//***@')
    .replace(/(^|[;=\s])([^@\s;:]+):([^@\s;]+)@/g, '$1***@');
}

function validateProxyUrl(raw) {
  const val = typeof raw === 'string' ? raw.trim() : '';
  if (!val) return { ok: true, value: '', parsed: null };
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
    return { ok: false, message: '代理地址不能包含用户名或密码，请在插件设置中单独填写认证信息' };
  }
  if (parsed.port) {
    const p = Number(parsed.port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      return { ok: false, message: '代理端口必须是 1-65535 的整数' };
    }
  }
  return { ok: true, value: val, parsed };
}

function validateNodeMirror(raw) {
  const val = typeof raw === 'string' ? raw.trim() : '';
  if (!val) return { ok: true, value: '' };
  let parsed;
  try {
    parsed = new URL(val);
  } catch {
    return { ok: false, message: 'Node.js 镜像地址格式无效，请使用完整的 https:// 地址' };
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

function isPlaintextProxyProtocol(protocol) {
  return protocol === 'http:' || protocol === 'socks:' || protocol === 'socks4:'
    || protocol === 'socks4a:' || protocol === 'socks5:' || protocol === 'socks5h:';
}

function maskValue(raw) {
  const val = typeof raw === 'string' ? raw.trim() : '';
  if (!val) return '';
  return /:\/\//.test(val) ? maskUrl(val) : maskUserinfoString(val);
}

// 代理密码只能用在用户保存时授权的协议、主机和端口上。
function authScopeMatchesProxy(scope, proxyCheck) {
  if (!scope || typeof scope !== 'object') return false;
  if (!proxyCheck || !proxyCheck.ok || !proxyCheck.parsed) return false;
  if (!ALLOWED_PROXY_PROTOCOLS.has(scope.protocol)) return false;
  const host = String(scope.host || '').toLowerCase();
  const port = Number(scope.port);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return false;
  const parsed = proxyCheck.parsed;
  const actualHost = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const actualPort = parsed.port ? Number(parsed.port) : defaultPortForProtocol(parsed.protocol);
  return parsed.protocol === scope.protocol && actualHost === host && actualPort === port;
}

const REQUIRED_LOOPBACK = ['localhost', '127.0.0.1', '::1'];
const SAFE_BYPASS_ITEM = /^[A-Za-z0-9_.*:\[\]\/-]+$/;

function normalizeBypassRules(raw) {
  const source = typeof raw === 'string' ? raw : '';
  const items = source
    .split(/[,;\r\n]+/)
    .map((s) => s.trim().slice(0, 255))
    .filter((s) => s && SAFE_BYPASS_ITEM.test(s));
  return Array.from(new Set([...REQUIRED_LOOPBACK, ...items])).join(',');
}

function defaultPortForProtocol(protocol) {
  if (protocol === 'https:') return 443;
  if (protocol === 'http:') return 80;
  return 1080;
}

function execFilePromise(file, args, options = {}) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: 5000, maxBuffer: 512 * 1024, ...options }, (err, stdout, stderr) => {
      resolve({
        ok: !err,
        code: err && typeof err.code === 'number' ? err.code : 0,
        stdout: typeof stdout === 'string' ? stdout : '',
        stderr: typeof stderr === 'string' ? stderr : '',
        error: err ? err.message : null,
      });
    });
  });
}

function parseRegQueryValues(stdout) {
  const map = new Map();
  const lines = String(stdout || '').split(/\r?\n/);
  for (const line of lines) {
    const match = line.match(/^\s{4}(.+?)\s{4}(REG_[A-Z_]+)\s{4}(.*)$/);
    if (!match) continue;
    const [, name, type, value] = match;
    map.set(name, { name, type, value: value.trimEnd() });
  }
  return map;
}

async function readWindowsRegistrySnapshot() {
  const [envRes, inetRes] = await Promise.all([
    execFilePromise('reg.exe', ['query', 'HKCU\\Environment']),
    execFilePromise('reg.exe', ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings']),
  ]);

  const envEntries = envRes.ok ? parseRegQueryValues(envRes.stdout) : new Map();
  const userEnv = {};
  const userEnvRawKeys = {};

  for (const group of PROXY_ENV_GROUPS) {
    const matches = [];
    for (const [k, entry] of envEntries.entries()) {
      if (k.toLowerCase() === group.canonical.toLowerCase()) {
        matches.push(entry);
      }
    }
    if (matches.length > 0) {
      const primary = matches[0];
      userEnv[group.canonical] = group.canonical.includes('MIRROR')
        ? maskValue(primary.value)
        : group.canonical.includes('PROXY') && group.canonical !== 'NO_PROXY'
          ? maskUrl(primary.value)
          : primary.value;
      userEnvRawKeys[group.canonical] = matches.map((m) => m.name);
    } else {
      userEnv[group.canonical] = '';
      userEnvRawKeys[group.canonical] = [];
    }
  }

  const inetEntries = inetRes.ok ? parseRegQueryValues(inetRes.stdout) : new Map();
  const proxyEnableEntry = inetEntries.get('ProxyEnable');
  const proxyEnabled = proxyEnableEntry ? parseInt(proxyEnableEntry.value, 16) === 1 || proxyEnableEntry.value === '1' : false;
  const systemProxy = {
    enabled: proxyEnabled,
    server: maskUserinfoString(inetEntries.get('ProxyServer')?.value || ''),
    override: inetEntries.get('ProxyOverride')?.value || '',
    pacUrl: maskUrl(inetEntries.get('AutoConfigURL')?.value || ''),
  };

  return { userEnv, userEnvRawKeys, systemProxy };
}

const MANAGED_ENV_FILE = path.join(os.homedir(), '.config', 'cindy', 'network-proxy.env');
const ENV_D_DIR = path.join(os.homedir(), '.config', 'environment.d');
const ENV_D_FILE = path.join(ENV_D_DIR, '90-cindy-network-proxy.conf');
const RC_MARKER = '# cindy-network-proxy';
const RC_LINE = `[ -f "${MANAGED_ENV_FILE}" ] && . "${MANAGED_ENV_FILE}" ${RC_MARKER}`;

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function sanitizeEnvValue(value) {
  return String(value).replace(/[\u0000\r\n]/g, '');
}

// systemd environment.d / EnvironmentFile 值序列化：无特殊字符原文输出，否则用引号包裹。
function environmentDValue(value) {
  const v = sanitizeEnvValue(value);
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(v)) return v;
  if (!v.includes("'")) return `'${v}'`;
  return `"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

// 仅用于真正需要认证的运行时调用；凭证永远不进入配置、日志或工具结果。
// 调用方必须先把目标范围与保存的授权范围比对过。
function proxyUrlWithAuth(baseUrl, username, password) {
  if (!baseUrl) return '';
  if (!username && !password) return baseUrl;
  try {
    const parsed = new URL(baseUrl);
    if (username) parsed.username = encodeURIComponent(username);
    if (password) parsed.password = encodeURIComponent(password);
    return parsed.toString().replace(/\/$/, baseUrl.endsWith('/') ? '/' : '');
  } catch {
    return baseUrl;
  }
}

// Desktop Entry Exec 参数引号：空格与 ; " ' \\ > < ~ | & $ * ? # ( ) ` 等保留字符需加双引号，
// 引号内 " ` $ \\ 需转义，% 作为字段码需写成 %%。
function desktopExecArg(value) {
  const str = String(value).replace(/%/g, '%%');
  const escaped = str.replace(/(["`$\\])/g, '\\$1');
  return /[\s"'\\><~|&;$*?#()`]/.test(str) ? `"${escaped}"` : escaped;
}

function parseManagedEnvFile() {
  const out = {};
  try {
    const content = fs.readFileSync(MANAGED_ENV_FILE, 'utf8');
    for (const line of content.split(/\r?\n/)) {
      const m = line.match(/^export\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
      if (!m) continue;
      const raw = m[2].trim();
      if (raw.startsWith("'") && raw.endsWith("'")) {
        out[m[1]] = raw.slice(1, -1).replace(/'\\''/g, "'");
      } else {
        out[m[1]] = raw;
      }
    }
  } catch {
    // ignore
  }
  return out;
}

function rcFilesToManage() {
  const home = os.homedir();
  const files = [path.join(home, '.profile')];
  for (const name of ['.bashrc', '.zshrc']) {
    const p = path.join(home, name);
    if (fs.existsSync(p)) files.push(p);
  }
  return files;
}

function writeRcBlocks(enable) {
  for (const file of rcFilesToManage()) {
    try {
      let content = '';
      try { content = fs.readFileSync(file, 'utf8'); } catch { content = ''; }
      const lines = content.split(/\r?\n/).filter((line) => !line.includes(RC_MARKER));
      if (enable) lines.push(RC_LINE);
      const next = lines.join('\n').replace(/\n*$/, '\n');
      if (next !== content) fs.writeFileSync(file, next);
    } catch {
      // best effort
    }
  }
}

async function writeUnixEnv(desired) {
  const entries = Object.entries(desired)
    .filter(([, v]) => v)
    .map(([k, v]) => [k, sanitizeEnvValue(v)]);
  if (entries.length === 0) {
    try { fs.rmSync(MANAGED_ENV_FILE, { force: true }); } catch {}
  } else {
    fs.mkdirSync(path.dirname(MANAGED_ENV_FILE), { recursive: true });
    const content = entries.map(([k, v]) => `export ${k}=${shellQuote(v)}`).join('\n') + '\n';
    fs.writeFileSync(MANAGED_ENV_FILE, content);
  }
  writeRcBlocks(entries.length > 0);

  if (process.platform === 'linux') {
    try {
      if (entries.length === 0) {
        fs.rmSync(ENV_D_FILE, { force: true });
      } else {
        fs.mkdirSync(ENV_D_DIR, { recursive: true });
        fs.writeFileSync(ENV_D_FILE, entries.map(([k, v]) => `${k}=${environmentDValue(v)}`).join('\n') + '\n');
      }
    } catch {
      // best effort
    }
  }

  if (IS_MAC) {
    // 让新启动的 GUI 应用也能读到（对已运行的进程无效）
    for (const group of PROXY_ENV_GROUPS) {
      const val = desired[group.canonical] || '';
      await execFilePromise('launchctl', val ? ['setenv', group.canonical, val] : ['unsetenv', group.canonical]);
    }
  }
}

function parseScutilProxy(output) {
  const map = {};
  const exceptions = [];
  for (const line of String(output || '').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Za-z][A-Za-z0-9_]*)\s*:\s*(.+?)\s*$/);
    if (m) {
      map[m[1]] = m[2];
      continue;
    }
    const ex = line.match(/^\s*\d+\s*:\s*(.+?)\s*$/);
    if (ex) exceptions.push(ex[1]);
  }
  const parts = [];
  if (map.HTTPEnable === '1' && map.HTTPProxy) parts.push(`http=${map.HTTPProxy}:${map.HTTPPort || 80}`);
  if (map.HTTPSEnable === '1' && map.HTTPSProxy) parts.push(`https=${map.HTTPSProxy}:${map.HTTPSPort || 443}`);
  if (map.SOCKSEnable === '1' && map.SOCKSProxy) parts.push(`socks=${map.SOCKSProxy}:${map.SOCKSPort || 1080}`);
  return {
    enabled: parts.length > 0,
    server: maskUserinfoString(parts.join(';')),
    override: exceptions.join(';'),
    pacUrl: maskUrl(map.ProxyAutoConfigURLString || ''),
  };
}

async function readUnixSystemProxy() {
  if (IS_MAC) {
    const res = await execFilePromise('/usr/sbin/scutil', ['--proxy']);
    return res.ok ? parseScutilProxy(res.stdout) : { enabled: false, server: '', override: '', pacUrl: '' };
  }
  if (process.platform === 'linux') {
    const modeRes = await execFilePromise('gsettings', ['get', 'org.gnome.system.proxy', 'mode']);
    const mode = modeRes.ok ? modeRes.stdout.trim().replace(/^'|'$/g, '') : '';
    if (mode !== 'manual') return { enabled: false, server: '', override: '', pacUrl: '' };
    const queries = {
      httpHost: ['get', 'org.gnome.system.proxy.http', 'host'],
      httpPort: ['get', 'org.gnome.system.proxy.http', 'port'],
      httpsHost: ['get', 'org.gnome.system.proxy.https', 'host'],
      httpsPort: ['get', 'org.gnome.system.proxy.https', 'port'],
      socksHost: ['get', 'org.gnome.system.proxy.socks', 'host'],
      socksPort: ['get', 'org.gnome.system.proxy.socks', 'port'],
      ignore: ['get', 'org.gnome.system.proxy', 'ignore-hosts'],
    };
    const values = {};
    for (const [key, args] of Object.entries(queries)) {
      const r = await execFilePromise('gsettings', args);
      values[key] = r.ok ? r.stdout.trim() : '';
    }
    const clean = (v) => v.replace(/^'|'$/g, '').replace(/^uint32\s+/, '').trim();
    const parts = [];
    if (clean(values.httpHost)) parts.push(`http=${clean(values.httpHost)}:${clean(values.httpPort) || 80}`);
    if (clean(values.httpsHost)) parts.push(`https=${clean(values.httpsHost)}:${clean(values.httpsPort) || 443}`);
    if (clean(values.socksHost)) parts.push(`socks=${clean(values.socksHost)}:${clean(values.socksPort) || 1080}`);
    const override = clean(values.ignore)
      .replace(/[[\]']/g, '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .join(';');
    return { enabled: parts.length > 0, server: maskUserinfoString(parts.join(';')), override, pacUrl: '' };
  }
  return { enabled: false, server: '', override: '', pacUrl: '' };
}

async function readSystemSnapshot() {
  if (IS_WIN) return readWindowsRegistrySnapshot();
  const parsed = parseManagedEnvFile();
  const userEnv = {};
  const userEnvRawKeys = {};
  for (const group of PROXY_ENV_GROUPS) {
    const raw = parsed[group.canonical] || '';
    userEnv[group.canonical] = group.canonical.includes('MIRROR')
      ? maskValue(raw)
      : group.canonical.includes('PROXY') && group.canonical !== 'NO_PROXY'
        ? maskUrl(raw)
        : raw;
    userEnvRawKeys[group.canonical] = raw ? [group.canonical] : [];
  }
  const systemProxy = await readUnixSystemProxy();
  return { userEnv, userEnvRawKeys, systemProxy };
}

function readProcessProxyEnv() {
  const out = {};
  for (const group of PROXY_ENV_GROUPS) {
    let val = '';
    for (const alias of group.aliases) {
      if (typeof process.env[alias] === 'string' && process.env[alias].trim()) {
        val = process.env[alias].trim();
        break;
      }
    }
    out[group.canonical] = group.canonical.includes('MIRROR')
      ? maskValue(val)
      : group.canonical.includes('PROXY') && group.canonical !== 'NO_PROXY'
        ? maskUrl(val)
        : val;
  }
  return out;
}

function probePort(host, port, timeoutMs = 250) {
  return new Promise((resolve) => {
    let settled = false;
    const socket = net.connect({ host, port });
    const done = (open) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
  });
}

async function scanLocalProxyPorts() {
  const results = await Promise.all(COMMON_PROXY_PORTS.map(async (port) => {
    const open = await probePort('127.0.0.1', port);
    if (!open) return null;
    const scheme = SOCKS_STYLE_PORTS.has(port) ? 'socks5' : 'http';
    return { url: `${scheme}://127.0.0.1:${port}`, source: 'port', label: `本地端口 ${port}` };
  }));
  return results.filter(Boolean);
}

function systemProxyCandidates(systemProxy) {
  if (!systemProxy || !systemProxy.enabled || !systemProxy.server) return [];
  const out = [];
  for (const part of String(systemProxy.server).split(';')) {
    const item = part.trim();
    if (!item) continue;
    const m = item.match(/^([a-z0-9]+)\s*=\s*(.+)$/i);
    const scheme = m ? m[1].toLowerCase() : 'http';
    const hostPort = (m ? m[2] : item).trim();
    const proto = scheme.startsWith('socks') ? 'socks5' : 'http';
    const check = validateProxyUrl(`${proto}://${hostPort}`);
    if (check.ok && check.value) {
      out.push({ url: check.value, source: 'system', label: `系统代理 (${scheme})` });
    }
  }
  return out;
}

function envProxyCandidates() {
  const out = [];
  for (const key of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy']) {
    const raw = process.env[key];
    if (!raw || !raw.trim()) continue;
    const check = validateProxyUrl(raw);
    if (check.ok && check.value) {
      out.push({ url: check.value, source: 'env', label: `环境变量 ${key}` });
    }
  }
  return out;
}

async function collectDetectedProxies(systemProxy) {
  const ports = await scanLocalProxyPorts();
  const list = [
    ...systemProxyCandidates(systemProxy),
    ...envProxyCandidates(),
    ...ports,
  ];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const key = item.url.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}

async function handlePortCheck(params) {
  const proxyUrl = typeof params?.proxyUrl === 'string' ? params.proxyUrl.trim() : '';
  const check = validateProxyUrl(proxyUrl);
  if (!check.ok) return { ok: false, errorCode: 'INVALID_PROXY_URL', message: check.message };
  if (!check.value) return { ok: false, errorCode: 'INVALID_PROXY_URL', message: '代理地址为空' };
  const parsed = new URL(check.value);
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  const port = parsed.port ? Number(parsed.port) : defaultPortForProtocol(parsed.protocol);
  const startedAt = Date.now();
  const reachable = await probePort(host, port, 800);
  const latencyMs = Date.now() - startedAt;
  return reachable
    ? { ok: true, reachable: true, host, port, latencyMs, message: `代理端口 ${host}:${port} 可达 (${latencyMs} ms)` }
    : { ok: true, reachable: false, host, port, latencyMs, message: `代理端口 ${host}:${port} 无法连接，请确认代理软件已启动` };
}

async function findCindyExecutable() {
  const res = await execFilePromise('powershell.exe', [
    '-NoProfile', '-NonInteractive', '-Command',
    'Get-Process Cindy -ErrorAction SilentlyContinue | Where-Object { $_.Path } | Select-Object -First 1 -ExpandProperty Path',
  ]);
  const fromProcess = res.ok ? res.stdout.split(/\r?\n/).map((s) => s.trim()).find(Boolean) : '';
  const candidates = [
    fromProcess,
    process.env.LOCALAPPDATA ? `${process.env.LOCALAPPDATA}\\Programs\\cindy\\Cindy.exe` : '',
    process.env.ProgramFiles ? `${process.env.ProgramFiles}\\Cindy\\Cindy.exe` : '',
  ];
  for (const candidate of candidates) {
    try {
      if (candidate && candidate.toLowerCase().endsWith('.exe') && fs.existsSync(candidate)) return candidate;
    } catch {
      // ignore
    }
  }
  return '';
}

function sanitizeShortcutName(raw) {
  const cleaned = String(raw || '').replace(/[\\/:*?"<>|\r\n]/g, '').trim().slice(0, 64);
  return cleaned || 'Cindy (代理)';
}

// Windows 命令行按 CommandLineToArgvW 规则逐个参数加引号串行化。
function windowsArg(value) {
  const str = String(value).replace(/[\u0000\r\n]/g, '');
  if (!str) return '""';
  if (!/[\s"]/.test(str)) return str;
  let out = '"';
  let backslashes = 0;
  for (const ch of str) {
    if (ch === '\\') {
      backslashes += 1;
    } else if (ch === '"') {
      out += '\\'.repeat(backslashes * 2 + 1) + '"';
      backslashes = 0;
    } else {
      out += '\\'.repeat(backslashes) + ch;
      backslashes = 0;
    }
  }
  out += '\\'.repeat(backslashes * 2) + '"';
  return out;
}

function runPowerShellWithStdin(script, payload, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error('PowerShell 执行超时'));
    }, timeoutMs);
    child.stdout.on('data', (d) => { stdout += d.toString(); });
    child.stderr.on('data', (d) => { stderr += d.toString(); });
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (code === 0) resolve(stdout.trim());
      else reject(new Error(stderr.trim() || `PowerShell exited with code ${code}`));
    });
    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();
  });
}

async function handleShortcut(params) {
  const action = params?.action === 'remove' ? 'remove' : 'create';
  const proxyCheck = validateProxyUrl(params?.proxyUrl || '');
  if (!proxyCheck.ok) return { ok: false, errorCode: 'INVALID_PROXY_URL', message: proxyCheck.message };

  const bypass = normalizeBypassRules(params?.bypassRules || '');
  const http1Compat = Boolean(params?.http1Compat);
  const name = sanitizeShortcutName(params?.name);
  const fileProxyUrl = proxyOrigin(proxyCheck.value);
  const credentialsOmitted = false;

  // 快捷方式只接受合法的代理主机与端口，不写认证信息。
  let proxyHost = '';
  try {
    proxyHost = fileProxyUrl ? new URL(fileProxyUrl).hostname : '';
  } catch {
    proxyHost = '';
  }
  const proxyPort = fileProxyUrl
    ? (proxyCheck.parsed.port ? Number(proxyCheck.parsed.port) : defaultPortForProtocol(proxyCheck.parsed.protocol))
    : 0;
  if (fileProxyUrl && (!proxyHost || !Number.isInteger(proxyPort) || proxyPort < 1 || proxyPort > 65535)) {
    return { ok: false, errorCode: 'INVALID_PROXY_URL', message: '代理主机或端口不合法' };
  }

  const flags = [];
  if (http1Compat) flags.push('--disable-http2');
  if (fileProxyUrl) flags.push(`--proxy-server=${fileProxyUrl}`);
  if (bypass) flags.push(`--proxy-bypass-list=${bypass.replace(/,/g, ';')}`);
  const flagArgs = flags.map((f) => f.replace(/[\u0000\r\n]/g, ''));

  if (!IS_WIN) return handleUnixShortcut({ action, name, flags: flagArgs, credentialsOmitted });

  const exePath = await findCindyExecutable();
  if (!exePath) {
    return { ok: false, errorCode: 'CINDY_EXE_NOT_FOUND', message: '未找到 Cindy.exe，请先在系统中安装 Cindy' };
  }

  const SHORTCUT_MARKER = 'Created by Cindy Network Proxy plugin';
  const script = [
    '$ErrorActionPreference = "Stop"',
    '$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json',
    '$desktop = [Environment]::GetFolderPath("Desktop")',
    '$path = Join-Path $desktop ($payload.name + ".lnk")',
    '$shell = New-Object -ComObject WScript.Shell',
    'if (Test-Path -LiteralPath $path) {',
    '  $existing = $shell.CreateShortcut($path)',
    '  if ([string]$existing.Description -ne [string]$payload.marker) { Write-Output ("NOTOURS|" + $path); exit 0 }',
    '}',
    'if ($payload.action -eq "remove") {',
    '  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force; Write-Output ("REMOVED|" + $path) } else { Write-Output ("MISSING|" + $path) }',
    '} else {',
    '  $shortcut = $shell.CreateShortcut($path)',
    '  $shortcut.TargetPath = [string]$payload.target',
    '  $shortcut.Arguments = [string]$payload.arguments',
    '  $shortcut.WorkingDirectory = [string]$payload.workdir',
    '  $shortcut.Description = [string]$payload.marker',
    '  $shortcut.Save()',
    '  Write-Output ("SAVED|" + $path)',
    '}',
  ].join('\n');

  const output = await runPowerShellWithStdin(script, {
    action,
    name,
    marker: SHORTCUT_MARKER,
    target: exePath,
    arguments: flagArgs.map(windowsArg).join(' '),
    workdir: exePath.replace(/\\[^\\]+$/, ''),
  });

  const [state, shortcutPath] = output.split('|');
  if (state === 'NOTOURS') {
    return {
      ok: false,
      errorCode: 'SHORTCUT_NOT_OWNED',
      message: `同名快捷方式不是本插件创建的，不会覆盖或删除：${shortcutPath}`,
      path: shortcutPath || '',
    };
  }
  return {
    ok: true,
    action,
    state: state === 'SAVED' ? 'created' : state === 'REMOVED' ? 'removed' : 'missing',
    path: shortcutPath || '',
    target: exePath,
    arguments: flagArgs.map(windowsArg).join(' '),
    proxyHost: maskUserinfoString(proxyHost),
    proxyPort,
    name,
    credentialsOmitted,
  };
}

async function findCindyExecutableUnix() {
  try {
    for (const pid of fs.readdirSync('/proc')) {
      if (!/^\d+$/.test(pid)) continue;
      try {
        const comm = fs.readFileSync(`/proc/${pid}/comm`, 'utf8').trim();
        if (!/^cindy/i.test(comm)) continue;
        const exe = fs.readlinkSync(`/proc/${pid}/exe`);
        if (exe) return exe;
      } catch {
        // ignore
      }
    }
  } catch {
    // /proc 不可用时继续尝试 PATH
  }
  const res = await execFilePromise('which', ['cindy']);
  return res.ok ? res.stdout.split(/\r?\n/).map((s) => s.trim()).find(Boolean) || '' : '';
}

async function handleUnixShortcut({ action, name, flags, credentialsOmitted }) {
  const desktopDir = path.join(os.homedir(), 'Desktop');
  const file = IS_MAC
    ? path.join(desktopDir, `${name}.command`)
    : path.join(desktopDir, `${name}.desktop`);
  const marker = IS_MAC ? '# managed-by cindy-network-proxy plugin' : 'X-Cindy-Network-Proxy=true';

  let ownership = 'missing';
  if (fs.existsSync(file)) {
    try {
      ownership = fs.readFileSync(file, 'utf8').includes(marker) ? 'owned' : 'foreign';
    } catch {
      ownership = 'foreign';
    }
  }
  if (ownership === 'foreign') {
    return {
      ok: false,
      errorCode: 'SHORTCUT_NOT_OWNED',
      message: `同名快捷方式不是本插件创建的，不会覆盖或删除：${file}`,
      path: file,
    };
  }

  if (action === 'remove') {
    const existed = ownership === 'owned';
    try { fs.rmSync(file, { force: true }); } catch {
      // ignore
    }
    return { ok: true, action, state: existed ? 'removed' : 'missing', path: file, target: IS_MAC ? 'Cindy' : '', arguments: flags.join(' '), name };
  }

  fs.mkdirSync(desktopDir, { recursive: true });

  if (IS_MAC) {
    const content = [
      '#!/bin/zsh',
      marker,
      `open -a "Cindy" --args ${flags.map(shellQuote).join(' ')}`,
      '',
    ].join('\n');
    fs.writeFileSync(file, content);
    fs.chmodSync(file, 0o755);
    return {
      ok: true, action, state: 'created', path: file, target: 'Cindy', arguments: flags.join(' '), name, credentialsOmitted,
      note: 'Cindy 未运行时双击生效；若被系统拦截，请在「系统设置 → 隐私与安全性」中允许。',
    };
  }

  const exe = await findCindyExecutableUnix();
  if (!exe) {
    return { ok: false, errorCode: 'CINDY_EXE_NOT_FOUND', message: '未找到 Cindy 可执行文件' };
  }
  const execLine = [exe, ...flags].map(desktopExecArg).join(' ');
  const content = [
    '[Desktop Entry]',
    'Type=Application',
    `Name=${name}`,
    `Exec=${execLine}`,
    marker,
    'Terminal=false',
    '',
  ].join('\n');
  fs.writeFileSync(file, content);
  fs.chmodSync(file, 0o755);
  return {
    ok: true, action, state: 'created', path: file, target: exe, arguments: flags.join(' '), name, credentialsOmitted,
    note: 'GNOME 桌面首次双击需右键选择「允许启动」。',
  };
}

async function handleInspect(params) {
  const processEnv = readProcessProxyEnv();
  let userEnv = {};
  let userEnvRawKeys = {};
  let systemProxy = { enabled: false, server: '', override: '', pacUrl: '' };

  const snapshot = await readSystemSnapshot();
  userEnv = snapshot.userEnv;
  userEnvRawKeys = snapshot.userEnvRawKeys;
  systemProxy = snapshot.systemProxy;

  const snippets = params && params.config ? buildSnippets(params.config) : null;
  const detected = await collectDetectedProxies(systemProxy);

  return {
    ok: true,
    platform: process.platform,
    nodeVersion: process.version,
    processEnv,
    userEnv,
    userEnvRawKeys,
    systemProxy,
    detected,
    snippets,
  };
}

function quotePsSingle(value) {
  return `'${String(value).replace(/'/g, "''")}'`;
}

function quoteBashSingle(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

// 生成脚本与启动参数只接受代理的协议、主机和端口，路径、查询和凭据一律丢弃。
function proxyOrigin(baseUrl) {
  const check = validateProxyUrl(baseUrl || '');
  if (!check.ok || !check.parsed) return '';
  const host = check.parsed.hostname;
  const port = check.parsed.port ? Number(check.parsed.port) : defaultPortForProtocol(check.parsed.protocol);
  return `${check.parsed.protocol}//${host}:${port}`;
}

function buildSnippets({ proxyUrl, bypassRules, nodeMirror, http1Compat }) {
  const noProxy = normalizeBypassRules(bypassRules);
  const psLines = [];
  const bashLines = [];
  const origin = proxyOrigin(proxyUrl);
  const safeMirror = maskValue(nodeMirror);

  if (origin) {
    psLines.push(`$env:HTTP_PROXY = ${quotePsSingle(origin)}`);
    psLines.push(`$env:HTTPS_PROXY = ${quotePsSingle(origin)}`);
    psLines.push(`$env:ALL_PROXY = ${quotePsSingle(origin)}`);
    bashLines.push(`export HTTP_PROXY=${quoteBashSingle(origin)}`);
    bashLines.push(`export HTTPS_PROXY=${quoteBashSingle(origin)}`);
    bashLines.push(`export ALL_PROXY=${quoteBashSingle(origin)}`);
  } else {
    psLines.push('Remove-Item Env:HTTP_PROXY,Env:HTTPS_PROXY,Env:ALL_PROXY -ErrorAction SilentlyContinue');
    bashLines.push('unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy');
  }

  if (noProxy) {
    psLines.push(`$env:NO_PROXY = ${quotePsSingle(noProxy)}`);
    bashLines.push(`export NO_PROXY=${quoteBashSingle(noProxy)}`);
  } else {
    psLines.push('Remove-Item Env:NO_PROXY -ErrorAction SilentlyContinue');
    bashLines.push('unset NO_PROXY no_proxy');
  }

  if (safeMirror) {
    psLines.push(`$env:NODEJS_ORG_MIRROR = ${quotePsSingle(safeMirror)}`);
    psLines.push(`$env:NVM_NODEJS_ORG_MIRROR = ${quotePsSingle(safeMirror)}`);
    bashLines.push(`export NODEJS_ORG_MIRROR=${quoteBashSingle(safeMirror)}`);
    bashLines.push(`export NVM_NODEJS_ORG_MIRROR=${quoteBashSingle(safeMirror)}`);
  }

  const flags = [];
  if (http1Compat) flags.push('--disable-http2');
  if (origin) flags.push(`--proxy-server=${origin}`);
  if (noProxy) flags.push(`--proxy-bypass-list=${noProxy.replace(/,/g, ';')}`);

  return {
    powershell: psLines.join('\n'),
    bash: bashLines.join('\n'),
    cindyFlagsPowerShell: flags.map(quotePsSingle).join(' '),
    cindyFlagsBash: flags.map(quoteBashSingle).join(' '),
  };
}

async function applyEnvUpdates(operations, desiredValues) {
  if (!IS_WIN) {
    await writeUnixEnv(desiredValues || {});
    return;
  }
  for (const op of operations) {
    const isDelete = op.value === null || op.value === '';
    const args = isDelete
      ? ['delete', 'HKCU\\Environment', '/v', op.name, '/f']
      : ['add', 'HKCU\\Environment', '/v', op.name, '/t', 'REG_SZ', '/d', String(op.value), '/f'];
    const res = await execFilePromise('reg.exe', args);
    if (!res.ok) {
      const output = `${res.stderr}\n${res.stdout}`.trim();
      // 删除不存在的键不算失败
      if (isDelete && /unable to find|找不到/i.test(output)) continue;
      throw new Error(output || `写入环境变量 ${op.name} 失败`);
    }
  }
  broadcastEnvChange();
}

function broadcastEnvChange() {
  if (!IS_WIN) return;
  // 广播 WM_SETTINGCHANGE 让资源管理器刷新缓存的用户环境变量。
  // 有窗口不响应消息时每个窗口最多等 1 秒，所以放到后台进程里执行，
  // 不阻塞面板操作，也不影响已经完成的注册表写入。
  try {
    const script = [
      'Add-Type -Namespace Win32 -Name NativeMethods -MemberDefinition \'[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Auto)] public static extern System.IntPtr SendMessageTimeout(System.IntPtr hWnd, uint Msg, System.UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out System.UIntPtr lpdwResult);\'',
      '$result = [System.UIntPtr]::Zero',
      '[Win32.NativeMethods]::SendMessageTimeout([System.IntPtr]0xffff, 0x1A, [System.UIntPtr]::Zero, "Environment", 2, 1000, [ref]$result) | Out-Null',
    ].join('\n');
    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
      windowsHide: true,
      stdio: 'ignore',
      detached: true,
    });
    child.unref();
  } catch {
    // 广播失败不影响已写入的注册表值
  }
}

async function handleApplyEnv(params, secrets) {
  const action = params?.action === 'clear' ? 'clear' : 'apply';
  const http1Compat = Boolean(params?.http1Compat);

  // 环境变量和启动命令不能携带凭证，那会留下无法清理的副本。
  let proxyUrl = '';
  let bypassRules = '';
  let nodeMirror = '';

  if (action === 'apply') {
    const pCheck = validateProxyUrl(params?.proxyUrl || '');
    if (!pCheck.ok) return { ok: false, errorCode: 'INVALID_PROXY_URL', message: pCheck.message };
    const mCheck = validateNodeMirror(params?.nodeMirror || '');
    if (!mCheck.ok) return { ok: false, errorCode: 'INVALID_MIRROR_URL', message: mCheck.message };
    proxyUrl = pCheck.value;
    bypassRules = typeof params?.bypassRules === 'string' ? params.bypassRules : '';
    nodeMirror = mCheck.value;
  }

  const hasUserInfo = (() => {
    try {
      const parsed = new URL(proxyUrl);
      return Boolean(parsed.username || parsed.password);
    } catch {
      return false;
    }
  })();
  const hasSavedPassword = typeof secrets?.proxy_password === 'string' && secrets.proxy_password.length > 0;
  const hasAuth = hasSavedPassword || hasUserInfo;

  const normalizedNoProxy = normalizeBypassRules(bypassRules);
  const snippets = buildSnippets({ proxyUrl, bypassRules, nodeMirror, http1Compat });

  const before = await readSystemSnapshot();
  const operations = [];

  const desiredValues = {
    HTTP_PROXY: action === 'apply' ? proxyUrl : '',
    HTTPS_PROXY: action === 'apply' ? proxyUrl : '',
    ALL_PROXY: action === 'apply' ? proxyUrl : '',
    NO_PROXY: action === 'apply' ? normalizedNoProxy : '',
    NODEJS_ORG_MIRROR: action === 'apply' ? nodeMirror : '',
    NVM_NODEJS_ORG_MIRROR: action === 'apply' ? nodeMirror : '',
  };

  for (const group of PROXY_ENV_GROUPS) {
    const existingKeys = before.userEnvRawKeys[group.canonical] || [];
    const desired = desiredValues[group.canonical] || '';

    if (!desired) {
      for (const existingKey of existingKeys) {
        operations.push({ name: existingKey, value: null });
      }
    } else {
      // Preserve primary existing key casing (e.g. http_proxy) to avoid duplicates, or use canonical name.
      const keepKey = existingKeys.length > 0 ? existingKeys[0] : group.canonical;
      for (let i = 1; i < existingKeys.length; i++) {
        operations.push({ name: existingKeys[i], value: null });
      }
      operations.push({ name: keepKey, value: desired });
    }
  }

  await applyEnvUpdates(operations, desiredValues);

  const after = await readSystemSnapshot();
  return {
    ok: true,
    action,
    applied: true,
    authApplied: false,
    authOmitted: hasAuth,
    authNote: hasAuth
      ? '环境变量和启动命令不带认证信息；保存的密码只用于插件自己的连通性测试。'
      : '',
    unsupportedWrite: false,
    normalizedNoProxy,
    snippets,
    userEnv: after.userEnv,
    systemProxy: after.systemProxy,
  };
}

function testFailure(code, statusCode) {
  const err = new Error(code);
  err.code = code;
  if (Number.isInteger(statusCode) && statusCode > 0) err.statusCode = statusCode;
  return err;
}

// 所有对外文案都是常量；原始响应、异常文本和代理自述不会进入结果。
const TEST_FAILURE_MESSAGES = {
  TCP_CONNECT_FAILED: '连接代理端口失败',
  TCP_CONNECT_TIMEOUT: '连接代理端口超时',
  DIRECT_CONNECT_FAILED: '直连失败',
  DIRECT_CONNECT_TIMEOUT: '直连超时',
  PROXY_HANDSHAKE_TIMEOUT: '与代理握手超时',
  PROXY_HANDSHAKE_CLOSED: '代理在握手期间关闭连接',
  PROXY_HANDSHAKE_FAILED: '与代理握手失败',
  PROXY_RESPONSE_TIMEOUT: '等待代理响应超时',
  PROXY_RESPONSE_INVALID: '代理响应无效',
  PROXY_RESPONSE_TOO_LARGE: '代理响应头过大',
  PROXY_CONNECT_STATUS: '代理拒绝了隧道请求',
  PROXY_TLS_FAILED: 'HTTPS 代理 TLS 握手失败',
  SOCKS_PROTOCOL: 'SOCKS 响应无效',
  SOCKS_AUTH_REJECTED: 'SOCKS 代理拒绝了认证方式',
  SOCKS_AUTH_TOO_LONG: 'SOCKS 认证信息过长',
  SOCKS_AUTH_FAILED: 'SOCKS 认证失败',
  SOCKS_TARGET_INVALID: 'SOCKS 目标地址无效',
  SOCKS_CONNECT_STATUS: 'SOCKS 隧道建立失败',
  TARGET_PROBE_TIMEOUT: '目标站点探测超时',
  TARGET_PROBE_FAILED: '目标站点探测失败',
  PROXY_TEST_FAILED: '代理测试失败',
};

function describeTestFailure(err, mode) {
  const rawCode = typeof err?.code === 'string' ? err.code : '';
  const code = TEST_FAILURE_MESSAGES[rawCode] ? rawCode : 'PROXY_TEST_FAILED';
  const statusCode = Number.isInteger(err?.statusCode) ? err.statusCode : null;
  let message = TEST_FAILURE_MESSAGES[code];
  if (mode === 'direct') {
    if (code === 'TCP_CONNECT_TIMEOUT') message = TEST_FAILURE_MESSAGES.DIRECT_CONNECT_TIMEOUT;
    else if (code === 'TCP_CONNECT_FAILED') message = TEST_FAILURE_MESSAGES.DIRECT_CONNECT_FAILED;
  }
  return { errorCode: code, statusCode, message };
}

function connectTcp(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const socket = net.connect({ host, port });
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(testFailure('TCP_CONNECT_TIMEOUT'));
    }, timeoutMs);

    socket.once('connect', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ socket, tcpMs: Date.now() - start });
    });
    socket.once('error', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      reject(testFailure('TCP_CONNECT_FAILED'));
    });
  });
}

function readExact(socket, length, timeoutMs) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    const timer = setTimeout(() => {
      cleanup();
      reject(testFailure('PROXY_HANDSHAKE_TIMEOUT'));
    }, timeoutMs);

    function cleanup() {
      clearTimeout(timer);
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('close', onClose);
    }
    function onError() {
      cleanup();
      reject(testFailure('PROXY_HANDSHAKE_FAILED'));
    }
    function onClose() {
      cleanup();
      reject(testFailure('PROXY_HANDSHAKE_CLOSED'));
    }
    function onData(chunk) {
      chunks.push(chunk);
      total += chunk.length;
      if (total >= length) {
        cleanup();
        const combined = Buffer.concat(chunks);
        if (combined.length > length) {
          socket.unshift(combined.subarray(length));
        }
        resolve(combined.subarray(0, length));
      }
    }
    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('close', onClose);
  });
}

function readHttpHeadResponse(socket, timeoutMs) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    const timer = setTimeout(() => {
      cleanup();
      reject(testFailure('PROXY_RESPONSE_TIMEOUT'));
    }, timeoutMs);

    function cleanup() {
      clearTimeout(timer);
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('close', onClose);
    }
    function onError() {
      cleanup();
      reject(testFailure('PROXY_RESPONSE_INVALID'));
    }
    function onClose() {
      cleanup();
      const text = Buffer.concat(chunks).toString('latin1');
      if (text.includes('\r\n\r\n')) {
        resolve(text);
      } else {
        reject(testFailure('PROXY_RESPONSE_INVALID'));
      }
    }
    function onData(chunk) {
      chunks.push(chunk);
      const buf = Buffer.concat(chunks);
      const idx = buf.indexOf('\r\n\r\n');
      if (idx !== -1) {
        cleanup();
        const head = buf.subarray(0, idx + 4).toString('latin1');
        const rest = buf.subarray(idx + 4);
        if (rest.length > 0) socket.unshift(rest);
        resolve(head);
      } else if (buf.length > 32768) {
        cleanup();
        reject(testFailure('PROXY_RESPONSE_TOO_LARGE'));
      }
    }
    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('close', onClose);
  });
}

function probeTlsHead(rawSocket, targetUrl, timeoutMs) {
  return new Promise((resolve, reject) => {
    const targetPort = targetUrl.port ? Number(targetUrl.port) : (targetUrl.protocol === 'https:' ? 443 : 80);
    const isHttps = targetUrl.protocol === 'https:';
    const path = (targetUrl.pathname || '/') + (targetUrl.search || '');
    const hostHeader = targetUrl.port ? `${targetUrl.hostname}:${targetUrl.port}` : targetUrl.hostname;

    let stream = rawSocket;
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      stream.destroy();
      reject(testFailure('TARGET_PROBE_TIMEOUT'));
    }, timeoutMs);

    function done(err, statusCode) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      stream.destroy();
      if (err) reject(err);
      else resolve(statusCode);
    }

    function sendHttpRequest() {
      const req = `HEAD ${path} HTTP/1.1\r\nHost: ${hostHeader}\r\nUser-Agent: Cindy-NetworkProxy/1.0\r\nConnection: close\r\n\r\n`;
      stream.write(req);
      readHttpHeadResponse(stream, timeoutMs)
        .then((head) => {
          const line = head.split('\r\n')[0] || '';
          const m = line.match(/^HTTP\/\d\.\d\s+(\d{3})/);
          done(null, m ? Number(m[1]) : 0);
        })
        .catch((err) => done(err));
    }

    if (isHttps) {
      stream = tls.connect({
        socket: rawSocket,
        servername: targetUrl.hostname,
      });
      stream.once('secureConnect', sendHttpRequest);
      stream.once('error', () => done(testFailure('TARGET_PROBE_FAILED')));
    } else {
      sendHttpRequest();
    }
  });
}

async function testSocks5(socket, proxyParsed, targetHost, targetPort, timeoutMs) {
  const hasAuth = Boolean(proxyParsed.username || proxyParsed.password);
  const methods = hasAuth ? [0x00, 0x02] : [0x00];
  socket.write(Buffer.from([0x05, methods.length, ...methods]));

  const methodResp = await readExact(socket, 2, timeoutMs);
  if (methodResp[0] !== 0x05) throw testFailure('SOCKS_PROTOCOL');
  if (methodResp[1] === 0xff) throw testFailure('SOCKS_AUTH_REJECTED');

  if (methodResp[1] === 0x02) {
    const userBuf = Buffer.from(decodeURIComponent(proxyParsed.username || ''), 'utf8');
    const passBuf = Buffer.from(decodeURIComponent(proxyParsed.password || ''), 'utf8');
    if (userBuf.length > 255 || passBuf.length > 255) throw testFailure('SOCKS_AUTH_TOO_LONG');
    const authReq = Buffer.concat([
      Buffer.from([0x01, userBuf.length]),
      userBuf,
      Buffer.from([passBuf.length]),
      passBuf,
    ]);
    socket.write(authReq);
    const authResp = await readExact(socket, 2, timeoutMs);
    if (authResp[1] !== 0x00) throw testFailure('SOCKS_AUTH_FAILED');
  }

  let addrBuf;
  if (net.isIPv4(targetHost)) {
    addrBuf = Buffer.from([0x01, ...targetHost.split('.').map(Number)]);
  } else {
    const hostBuf = Buffer.from(targetHost, 'utf8');
    if (hostBuf.length > 255) throw testFailure('SOCKS_TARGET_INVALID');
    addrBuf = Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf]);
  }
  const portBuf = Buffer.allocUnsafe(2);
  portBuf.writeUInt16BE(targetPort, 0);
  socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrBuf, portBuf]));

  const head = await readExact(socket, 4, timeoutMs);
  if (head[0] !== 0x05) throw testFailure('SOCKS_PROTOCOL');
  if (head[1] !== 0x00) throw testFailure('SOCKS_CONNECT_STATUS', head[1]);

  if (head[3] === 0x01) {
    await readExact(socket, 6, timeoutMs);
  } else if (head[3] === 0x03) {
    const lenBuf = await readExact(socket, 1, timeoutMs);
    await readExact(socket, lenBuf[0] + 2, timeoutMs);
  } else if (head[3] === 0x04) {
    await readExact(socket, 18, timeoutMs);
  } else {
    throw testFailure('SOCKS_PROTOCOL');
  }
}

async function testSocks4(socket, targetHost, targetPort, timeoutMs) {
  const portBuf = Buffer.allocUnsafe(2);
  portBuf.writeUInt16BE(targetPort, 0);
  const isV4 = net.isIPv4(targetHost);
  const ipBuf = isV4
    ? Buffer.from(targetHost.split('.').map(Number))
    : Buffer.from([0x00, 0x00, 0x00, 0x01]);
  const parts = [Buffer.from([0x04, 0x01]), portBuf, ipBuf, Buffer.from([0x00])];
  if (!isV4) {
    parts.push(Buffer.from(targetHost, 'utf8'), Buffer.from([0x00]));
  }
  socket.write(Buffer.concat(parts));
  const resp = await readExact(socket, 8, timeoutMs);
  if (resp[1] !== 0x5a) {
    throw testFailure('SOCKS_CONNECT_STATUS', resp[1]);
  }
}

async function handleTest(params, secrets) {
  const rawProxy = typeof params?.proxyUrl === 'string' ? params.proxyUrl.trim() : '';
  const rawTarget = typeof params?.targetUrl === 'string' && params.targetUrl.trim()
    ? params.targetUrl.trim()
    : 'https://api.github.com';

  let targetUrl;
  try {
    targetUrl = new URL(rawTarget);
  } catch {
    return { ok: false, errorCode: 'INVALID_TARGET_URL', message: '测试目标 URL 格式无效' };
  }
  if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
    return { ok: false, errorCode: 'INVALID_TARGET_URL', message: '测试目标仅支持 http:// 或 https://' };
  }
  if (targetUrl.username || targetUrl.password) {
    return { ok: false, errorCode: 'INVALID_TARGET_URL', message: '测试目标 URL 不能包含用户名或密码' };
  }

  const proxyCheck = validateProxyUrl(rawProxy);
  if (!proxyCheck.ok) {
    return { ok: false, errorCode: 'INVALID_PROXY_URL', message: proxyCheck.message };
  }

  const targetDisplay = maskUrl(targetUrl.toString());
  const timeoutMs = 8000;
  const startAll = Date.now();
  const targetPort = targetUrl.port ? Number(targetUrl.port) : (targetUrl.protocol === 'https:' ? 443 : 80);

  if (!proxyCheck.parsed) {
    try {
      const { socket, tcpMs } = await connectTcp(targetUrl.hostname, targetPort, timeoutMs);
      const statusCode = await probeTlsHead(socket, targetUrl, timeoutMs);
      const totalMs = Date.now() - startAll;
      return {
        ok: true,
        reachable: true,
        mode: 'direct',
        targetUrl: targetDisplay,
        tcpMs,
        totalMs,
        statusCode,
        testedAt: new Date().toISOString(),
        message: `直连成功 (${totalMs} ms, HTTP ${statusCode})`,
      };
    } catch (err) {
      const failure = describeTestFailure(err, 'direct');
      return {
        ok: true,
        reachable: false,
        mode: 'direct',
        targetUrl: targetDisplay,
        totalMs: Date.now() - startAll,
        testedAt: new Date().toISOString(),
        errorCode: failure.errorCode,
        statusCode: failure.statusCode,
        message: failure.message,
      };
    }
  }

  // 保存的密码只会在授权版本一致、且本次请求的代理命中同一协议/主机/端口时使用。
  const savedPassword = typeof secrets?.proxy_password === 'string' ? secrets.proxy_password : '';
  const binding = params?.authBinding;
  const versionMatches = Boolean(binding)
    && binding.pending !== true
    && Number.isInteger(params?.authVersion)
    && binding.version === params.authVersion;
  const scopeAllowed = versionMatches && authScopeMatchesProxy(binding, proxyCheck);
  const plaintext = isPlaintextProxyProtocol(proxyCheck.parsed.protocol);
  // 默认阻止明文认证：必须由调用方在展示地址与风险后显式打开本次开关。
  const plaintextAllowed = !plaintext || params?.allowInsecureAuth === true;
  const useAuth = Boolean(savedPassword) && scopeAllowed && plaintextAllowed;
  const authUsername = useAuth && typeof params?.authUsername === 'string' ? params.authUsername : '';
  const authPassword = useAuth ? savedPassword : '';

  const runtimeProxy = useAuth
    ? proxyUrlWithAuth(proxyCheck.value, authUsername, authPassword)
    : proxyCheck.value;

  const proxyParsed = new URL(runtimeProxy);
  const proxyHost = proxyParsed.hostname;
  const proxyPort = proxyParsed.port ? Number(proxyParsed.port) : defaultPortForProtocol(proxyParsed.protocol);
  const mode = proxyParsed.protocol.replace(':', '');
  let socket = null;
  let tcpMs = 0;

  try {
    const conn = await connectTcp(proxyHost, proxyPort, timeoutMs);
    socket = conn.socket;
    tcpMs = conn.tcpMs;

    if (proxyParsed.protocol === 'http:' || proxyParsed.protocol === 'https:') {
      if (proxyParsed.protocol === 'https:') {
        socket = await new Promise((resolve, reject) => {
          const tlsSock = tls.connect({ socket, servername: proxyHost });
          const timer = setTimeout(() => {
            tlsSock.destroy();
            reject(testFailure('PROXY_TLS_FAILED'));
          }, timeoutMs);
          tlsSock.once('secureConnect', () => {
            clearTimeout(timer);
            resolve(tlsSock);
          });
          tlsSock.once('error', (err) => {
            clearTimeout(timer);
            tlsSock.destroy();
            reject(err);
          });
        });
      }

      const authHeader = (proxyParsed.username || proxyParsed.password)
        ? `Proxy-Authorization: Basic ${Buffer.from(`${decodeURIComponent(proxyParsed.username || '')}:${decodeURIComponent(proxyParsed.password || '')}`).toString('base64')}\r\n`
        : '';

      if (targetUrl.protocol === 'https:') {
        const authority = `${targetUrl.hostname}:${targetPort}`;
        socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${authHeader}Proxy-Connection: keep-alive\r\n\r\n`);
        const head = await readHttpHeadResponse(socket, timeoutMs);
        const statusLine = head.split('\r\n')[0] || '';
        const match = statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})/);
        const connectCode = match ? Number(match[1]) : 0;
        if (connectCode !== 200) {
          throw testFailure('PROXY_CONNECT_STATUS', connectCode || null);
        }
        const statusCode = await probeTlsHead(socket, targetUrl, timeoutMs);
        const totalMs = Date.now() - startAll;
        return {
          ok: true,
          reachable: true,
          mode,
          proxyDisplay: maskUrl(proxyCheck.value),
          targetUrl: targetDisplay,
          authUsed: useAuth,
          tcpMs,
          totalMs,
          statusCode,
          testedAt: new Date().toISOString(),
          message: `代理连通成功 (${totalMs} ms, HTTP ${statusCode})`,
        };
      }

      const path = targetUrl.toString();
      socket.write(`HEAD ${path} HTTP/1.1\r\nHost: ${targetUrl.host}\r\n${authHeader}Connection: close\r\n\r\n`);
      const head = await readHttpHeadResponse(socket, timeoutMs);
      const statusLine = head.split('\r\n')[0] || '';
      const match = statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})/);
      const statusCode = match ? Number(match[1]) : 0;
      socket.destroy();
      const totalMs = Date.now() - startAll;
      return {
        ok: true,
        reachable: true,
        mode,
        proxyDisplay: maskUrl(proxyCheck.value),
        targetUrl: targetDisplay,
        authUsed: useAuth,
        tcpMs,
        totalMs,
        statusCode,
        testedAt: new Date().toISOString(),
        message: `代理连通成功 (${totalMs} ms, HTTP ${statusCode})`,
      };
    }

    if (proxyParsed.protocol === 'socks4:' || proxyParsed.protocol === 'socks4a:') {
      await testSocks4(socket, targetUrl.hostname, targetPort, timeoutMs);
    } else {
      await testSocks5(socket, proxyParsed, targetUrl.hostname, targetPort, timeoutMs);
    }

    const statusCode = await probeTlsHead(socket, targetUrl, timeoutMs);
    const totalMs = Date.now() - startAll;
    return {
      ok: true,
      reachable: true,
      mode,
      proxyDisplay: maskUrl(proxyCheck.value),
      targetUrl: targetDisplay,
      authUsed: useAuth,
      tcpMs,
      totalMs,
      statusCode,
      testedAt: new Date().toISOString(),
      message: `SOCKS 代理连通成功 (${totalMs} ms, HTTP ${statusCode})`,
    };
  } catch (err) {
    if (socket && !socket.destroyed) {
      socket.destroy();
    }
    const failure = describeTestFailure(err, mode);
    return {
      ok: true,
      reachable: false,
      mode,
      proxyDisplay: maskUrl(proxyCheck.value),
      targetUrl: targetDisplay,
      authUsed: useAuth,
      tcpMs,
      totalMs: Date.now() - startAll,
      testedAt: new Date().toISOString(),
      errorCode: failure.errorCode,
      statusCode: failure.statusCode,
      message: failure.message,
    };
  }
}

readline.createInterface({ input: process.stdin }).on('line', async (line) => {
  if (!line.trim()) return;
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    reply({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    return;
  }

  try {
    if (request.method === 'proxy/inspect') {
      const result = await handleInspect(request.params || {});
      reply({ jsonrpc: '2.0', id: request.id, result });
      return;
    }
    if (request.method === 'proxy/applyEnv') {
      const result = await handleApplyEnv(request.params || {}, request.cindy?.secrets || {});
      reply({ jsonrpc: '2.0', id: request.id, result });
      return;
    }
    if (request.method === 'proxy/test') {
      const result = await handleTest(request.params || {}, request.cindy?.secrets || {});
      reply({ jsonrpc: '2.0', id: request.id, result });
      return;
    }
    if (request.method === 'proxy/portCheck') {
      const result = await handlePortCheck(request.params || {});
      reply({ jsonrpc: '2.0', id: request.id, result });
      return;
    }
    if (request.method === 'proxy/shortcut') {
      const result = await handleShortcut(request.params || {});
      reply({ jsonrpc: '2.0', id: request.id, result });
      return;
    }
    if (request.method === 'proxy/snippets') {
      const snippets = buildSnippets(request.params || {});
      reply({ jsonrpc: '2.0', id: request.id, result: { ok: true, snippets } });
      return;
    }
    reply({ jsonrpc: '2.0', id: request.id, error: { code: -32601, message: 'Method not found' } });
  } catch (err) {
    reply({
      jsonrpc: '2.0',
      id: request.id,
      error: { code: -32000, message: err && err.message ? err.message : 'Internal worker error' },
    });
  }
});
