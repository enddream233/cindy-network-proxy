'use strict';

(function () {
  const CHANNEL_NAME = 'network-proxy';
  const channel = typeof BroadcastChannel === 'function' ? new BroadcastChannel(CHANNEL_NAME) : null;
  const pending = new Map();

  const $ = (id) => document.getElementById(id);

  const I18N = {
    'zh-CN': {
      sectionTitle: '网络代理',
      enableTitle: '启用独立代理（免 TUN）',
      enableDesc: '默认关闭。不修改 Cindy 客户端文件，通过用户环境变量注入代理参数；之后每次启动 Cindy 与新终端自动生效。',
      statusNotApplied: '当前未启用代理',
      statusApplied: '当前用户环境已通过代理运行 ({url})',
      serverTitle: '代理服务器',
      detectBtn: '自动检测',
      noProxyTitle: '不走代理的地址（NO_PROXY）',
      noProxyHint: '会自动保留 localhost、127.0.0.1、::1',
      testBtn: '测试连通性',
      saveBtn: '保存设置',
      applyBtn: '立即生效',
      http1Title: '强制 HTTP/1.1（缓解 EOF）',
      http1Desc: '给 Cindy 启动参数注入 --disable-http2，禁用 HTTP/2 长连接复用，缓解部分代理网关下停顿后的断连。',
      detecting: '正在检测…',
      detectingEmpty: '未检测到可用代理',
      detected: '已检测到 {url}',
      testing: '正在测试连通性…',
      applying: '正在应用…',
      saving: '正在保存…',
      saved: '设置已保存',
      applied: '已写入用户环境变量，新启动的 Cindy 与终端将生效。',
      autoOn: '已开启自动代理，之后每次启动 Cindy 都会自动生效。',
      autoOff: '已关闭自动代理，并清除代理环境变量。',
      hostRequired: '请先填写代理主机地址',
      forceHint: '再次点击「立即生效」将强制应用',
      copyFallback: '操作失败',
      authTitle: '代理认证（可选）',
      authDesc: '密码交给系统安全存储，并且只绑定到下方这个协议、主机和端口。',
      usernamePlaceholder: '用户名',
      passwordPlaceholder: '密码（留空表示不修改）',
      passwordSaved: '密码已保存到安全存储',
      passwordSavedTail: '密码已保存到安全存储（尾号 {tail}）',
      passwordNotSaved: '未保存密码',
      passwordCleared: '已清除保存的密码',
      clearPassword: '清除密码',
      allowInsecureTitle: '明文代理单独确认',
      allowInsecureDesc: 'HTTP 与 SOCKS 的代理认证是明文发送的，同一链路上的程序可以读到密码。开启后每次测试都会先显示代理地址和风险。',
      plaintextNotAllowed: '这个代理使用明文协议，密码不会发送。如果确实需要，先打开「明文代理单独确认」。',
      authStale: '代理端点已改变，旧密码不再用于这个地址。请重新保存认证信息。',
      authCancel: '取消',
    },
    en: {
      sectionTitle: 'Network Proxy',
      enableTitle: 'Enable standalone proxy (no TUN)',
      enableDesc: 'Off by default. Does not modify Cindy client files; injects proxy settings through user environment variables so every Cindy startup and new terminal inherits them.',
      statusNotApplied: 'Proxy is not enabled',
      statusApplied: 'User environment is running through the proxy ({url})',
      serverTitle: 'Proxy server',
      detectBtn: 'Auto-detect',
      noProxyTitle: 'Addresses that bypass the proxy (NO_PROXY)',
      noProxyHint: 'localhost, 127.0.0.1 and ::1 are always kept',
      testBtn: 'Test connection',
      saveBtn: 'Save settings',
      applyBtn: 'Apply now',
      http1Title: 'Force HTTP/1.1 (mitigate EOF)',
      http1Desc: 'Injects --disable-http2 into Cindy launch arguments, disabling HTTP/2 connection reuse to mitigate disconnects behind some proxy gateways.',
      detecting: 'Detecting…',
      detectingEmpty: 'No proxy detected',
      detected: 'Detected {url}',
      testing: 'Testing connection…',
      applying: 'Applying…',
      saving: 'Saving…',
      saved: 'Settings saved',
      applied: 'Applied to user environment variables. New Cindy processes and terminals will use them.',
      autoOn: 'Auto proxy enabled; it will apply on every Cindy startup.',
      autoOff: 'Auto proxy disabled and proxy environment variables cleared.',
      hostRequired: 'Enter a proxy host first',
      forceHint: 'Click "Apply now" again to force apply',
      copyFallback: 'Operation failed',
      authTitle: 'Proxy authentication (optional)',
      authDesc: 'The password goes to secure OS storage and is bound to the protocol, host and port selected here.',
      usernamePlaceholder: 'Username',
      passwordPlaceholder: 'Password (leave empty to keep)',
      passwordSaved: 'Password saved in secure storage',
      passwordSavedTail: 'Password saved in secure storage (ends with {tail})',
      passwordNotSaved: 'No password saved',
      passwordCleared: 'Saved password cleared',
      clearPassword: 'Clear password',
      allowInsecureTitle: 'Confirm plaintext proxy auth',
      allowInsecureDesc: 'HTTP and SOCKS send proxy credentials in plaintext, so anything on the path can read the password. When enabled, every test first shows the proxy address and the risk.',
      plaintextNotAllowed: 'This proxy uses a plaintext scheme, so the password is not sent. Enable "Confirm plaintext proxy auth" if you really need it.',
      authStale: 'The proxy endpoint changed, so the saved password is no longer used for this address. Save the credentials again.',
      authCancel: 'Cancel',
    },
  };

  let currentLocale = 'zh-CN';
  let currentState = null;
  let busy = false;
  let forceNextApply = false;

  function t(key) {
    const lang = currentLocale.startsWith('zh') ? 'zh-CN' : 'en';
    return (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key;
  }

  function applyLocaleStrings() {
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const key = el.getAttribute('data-i18n');
      if (key) el.textContent = t(key);
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      const key = el.getAttribute('data-i18n-placeholder');
      if (key) el.placeholder = t(key);
    });
  }

  async function refreshAppContext() {
    try {
      const res = await fetch('/app-context');
      if (!res.ok) return;
      const data = await res.json();
      const ctx = data && data.context;
      if (ctx) {
        currentLocale = ctx.uiLocale || ctx.locale || 'zh-CN';
        applyLocaleStrings();
      }
    } catch {
      // ignore
    }
  }

  function wakeBrain() {
    return fetch('/wake').catch(() => null);
  }

  async function rpc(action, params) {
    const reqId = `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
    await wakeBrain();

    return new Promise((resolve, reject) => {
      let timer = null;
      let retryTimer = null;
      let attempts = 0;

      function cleanup() {
        clearTimeout(timer);
        clearInterval(retryTimer);
        pending.delete(reqId);
      }

      pending.set(reqId, (reply) => {
        cleanup();
        if (reply && reply.ok) {
          resolve(reply.result);
        } else {
          const err = new Error(reply?.error || '操作失败');
          err.code = reply?.code || '';
          reject(err);
        }
      });

      function sendOnce() {
        if (!channel) {
          cleanup();
          reject(new Error('BroadcastChannel 不可用'));
          return;
        }
        channel.postMessage({ type: 'panel-rpc', reqId, action, params });
      }

      sendOnce();
      retryTimer = setInterval(() => {
        attempts += 1;
        if (attempts > 8) {
          clearInterval(retryTimer);
          return;
        }
        sendOnce();
      }, 300);

      timer = setTimeout(() => {
        cleanup();
        reject(new Error('请求超时，请稍后重试'));
      }, 20000);
    });
  }

  if (channel) {
    channel.onmessage = (event) => {
      const data = event?.data;
      if (!data) return;
      if (data.type === 'panel-rpc-reply' && typeof data.reqId === 'string') {
        const cb = pending.get(data.reqId);
        if (cb) cb(data);
        return;
      }
      if (data.type === 'host-context-changed') {
        void refreshAppContext();
        return;
      }
      if (data.type === 'state-updated') {
        renderState({
          config: data.config || currentState?.config,
          system: data.system || currentState?.system,
          detected: data.detected || currentState?.detected,
        });
      }
    };
  }

  function showBanner(text, kind) {
    const banner = $('statusBanner');
    if (!text) {
      banner.hidden = true;
      banner.textContent = '';
      banner.className = 'status-banner';
      return;
    }
    banner.hidden = false;
    banner.textContent = text;
    banner.className = `status-banner ${kind || ''}`.trim();
  }

  function setBusy(nextBusy) {
    busy = nextBusy;
    ['applyBtn', 'testBtn', 'saveBtn', 'detectBtn', 'autoEnable', 'http1Compat', 'proxyScheme', 'proxyHost', 'proxyPort', 'bypassRules', 'proxyUsername', 'proxyPassword', 'allowInsecureAuth'].forEach((id) => {
      const el = $(id);
      if (el) el.disabled = nextBusy;
    });
  }

  function ensureSchemeOption(scheme) {
    const select = $('proxyScheme');
    if (!scheme) return;
    const exists = Array.from(select.options).some((opt) => opt.value === scheme);
    if (!exists) {
      const opt = document.createElement('option');
      opt.value = scheme;
      opt.textContent = scheme.toUpperCase();
      select.appendChild(opt);
    }
  }

  function parseProxyUrl(raw) {
    const value = String(raw || '').trim();
    if (!value) return { scheme: 'http', host: '', port: '' };
    try {
      const parsed = new URL(value);
      return {
        scheme: parsed.protocol.replace(':', ''),
        host: parsed.hostname.replace(/^\[|\]$/g, ''),
        port: parsed.port || '',
      };
    } catch {
      return { scheme: 'http', host: '', port: '' };
    }
  }

  function composeProxyUrl() {
    const scheme = $('proxyScheme').value || 'http';
    const host = $('proxyHost').value.trim();
    const port = $('proxyPort').value.trim();
    if (!host) return '';
    const hostPart = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
    return `${scheme}://${hostPart}${port ? `:${port}` : ''}`;
  }

  function updateServerValue() {
    const url = composeProxyUrl();
    $('serverValue').textContent = url || '—';
  }

  function renderStatusLine(system) {
    const dot = $('statusDot');
    const text = $('statusText');
    const applied = system?.userEnv?.HTTP_PROXY || '';
    if (applied) {
      dot.classList.add('on');
      text.textContent = t('statusApplied').replace('{url}', applied);
    } else {
      dot.classList.remove('on');
      text.textContent = t('statusNotApplied');
    }
  }

  function renderState(state) {
    if (!state) return;
    currentState = { ...currentState, ...state };
    const cfg = state.config || {};

    const parts = parseProxyUrl(cfg.proxyUrl);
    ensureSchemeOption(parts.scheme);
    $('proxyScheme').value = parts.scheme;
    $('proxyHost').value = parts.host;
    $('proxyPort').value = parts.port;
    $('bypassRules').value = cfg.bypassRules || '';
    $('proxyUsername').value = cfg.proxyUsername || '';
    $('allowInsecureAuth').checked = Boolean(cfg.allowInsecureAuth);
    $('http1Compat').checked = Boolean(cfg.http1Compat);
    $('autoEnable').checked = Boolean(cfg.autoEnable);

    void refreshPasswordState(
      typeof state.authSaved?.password === 'boolean' ? state.authSaved.password : undefined,
    );

    updateServerValue();
    renderStatusLine(state.system);
  }

  function readFormValues() {
    return {
      http1Compat: $('http1Compat').checked,
      proxyUrl: composeProxyUrl(),
      proxyUsername: $('proxyUsername').value.trim(),
      allowInsecureAuth: $('allowInsecureAuth').checked,
      bypassRules: $('bypassRules').value,
      activePresetId: currentState?.config?.activePresetId || 'direct',
    };
  }

  async function refreshPasswordState(savedHint) {
    let saved = typeof savedHint === 'boolean' ? savedHint : null;
    let tail = '';
    if (saved === null) {
      try {
        const res = await fetch('/secrets');
        if (res.ok) {
          const list = await res.json();
          const item = Array.isArray(list) ? list.find((entry) => entry.key === 'proxy_password') : null;
          saved = Boolean(item && item.saved);
          tail = item && item.tail ? item.tail : '';
        }
      } catch {
        saved = false;
      }
    }
    saved = Boolean(saved);
    $('passwordState').textContent = saved
      ? (tail ? t('passwordSavedTail').replace('{tail}', tail) : t('passwordSaved'))
      : t('passwordNotSaved');
    $('clearPasswordBtn').hidden = !saved;
  }

  // 回滚未提交的授权：重试一次，仍失败就直接清凭据，避免留下可沿用的旧状态。
  async function rollbackCredential(authVersion) {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const res = await rpc('abortCredentialAuth', { authVersion });
        if (!res || res.aborted !== false) return true;
      } catch {
        // 重试
      }
    }
    try {
      await rpc('clearCredentials', {});
    } catch {
      // 兜底失败时至少密码已被移除
    }
    return false;
  }

  // 密码与授权端点作为同一版本提交：先登记版本，再单独把密码交给主机。
  // 任一步失败都撤回版本并删除密码，旧授权不会被新密码沿用。
  async function authorizeCredential(values) {
    const input = $('proxyPassword');
    const value = input.value;
    if (!value) return null;
    const prep = await rpc('prepareCredentialAuth', {
      proxyUrl: values.proxyUrl,
      proxyUsername: values.proxyUsername,
    });
    try {
      const res = await fetch('/secrets/proxy_password', {
        method: 'PUT',
        body: JSON.stringify({ value }),
      });
      if (!res.ok) throw new Error(`保存密码失败 (HTTP ${res.status})`);
    } catch (err) {
      await rollbackCredential(prep.authVersion);
      throw err;
    }
    input.value = '';
    return prep.authVersion;
  }

  // 保存配置；若本次提交了密码，则带上它的版本号，配置写失败同样回滚。
  async function saveConfigWithCredential(values) {
    const credentialVersion = await authorizeCredential(values);
    const payload = credentialVersion === null ? values : { ...values, credentialVersion };
    try {
      const result = await rpc('saveConfig', payload);
      await refreshPasswordState();
      return result;
    } catch (err) {
      if (credentialVersion !== null) {
        await rollbackCredential(credentialVersion);
        await refreshPasswordState();
      }
      throw err;
    }
  }

  async function clearPassword() {
    const res = await fetch('/secrets/proxy_password', { method: 'DELETE' });
    if (!res.ok) throw new Error(`清除密码失败 (HTTP ${res.status})`);
    // 同时清掉插件自己的账号和绑定，不留下旧副本。
    await rpc('clearCredentials', {});
    $('proxyUsername').value = '';
    $('allowInsecureAuth').checked = false;
    await refreshPasswordState(false);
  }

  async function loadInitial() {
    await refreshAppContext();
    setBusy(true);
    try {
      const res = await rpc('getStatus', {});
      renderState(res);
    } catch (err) {
      showBanner(err.message || '加载失败', 'err');
    } finally {
      setBusy(false);
    }
  }

  ['proxyScheme', 'proxyHost', 'proxyPort'].forEach((id) => {
    $(id).addEventListener('input', updateServerValue);
    $(id).addEventListener('change', updateServerValue);
  });

  $('detectBtn').onclick = async () => {
    if (busy) return;
    setBusy(true);
    showBanner(t('detecting'), '');
    try {
      const res = await rpc('getStatus', {});
      renderState(res);
      const first = Array.isArray(res.detected) && res.detected.length ? res.detected[0] : null;
      if (first) {
        const parts = parseProxyUrl(first.url);
        ensureSchemeOption(parts.scheme);
        $('proxyScheme').value = parts.scheme;
        $('proxyHost').value = parts.host;
        $('proxyPort').value = parts.port;
        updateServerValue();
        showBanner(t('detected').replace('{url}', first.url), 'ok');
      } else {
        showBanner(t('detectingEmpty'), 'warn');
      }
    } catch (err) {
      showBanner(err.message, 'err');
    } finally {
      setBusy(false);
    }
  };

  $('saveBtn').onclick = async () => {
    if (busy) return;
    setBusy(true);
    showBanner(t('saving'), '');
    try {
      const result = await saveConfigWithCredential(readFormValues());
      renderState({ config: result.config, system: currentState?.system, detected: currentState?.detected });
      showBanner(t('saved'), 'ok');
    } catch (err) {
      showBanner(err.message, 'err');
    } finally {
      setBusy(false);
    }
  };

  $('applyBtn').onclick = async () => {
    if (busy) return;
    setBusy(true);
    showBanner(t('applying'), '');
    try {
      const values = readFormValues();
      const savedResult = await saveConfigWithCredential(values);
      renderState({ config: savedResult.config, system: currentState?.system, detected: currentState?.detected });
      const res = await rpc('applyEnv', { action: 'apply', ...values, force: forceNextApply });
      forceNextApply = false;
      renderState(res);
      showBanner(t('applied'), 'ok');
    } catch (err) {
      if (err.code === 'PORT_UNREACHABLE') {
        forceNextApply = true;
        showBanner(`${err.message} · ${t('forceHint')}`, 'warn');
      } else {
        forceNextApply = false;
        showBanner(err.message, 'err');
      }
    } finally {
      setBusy(false);
    }
  };

  $('testBtn').onclick = async () => {
    if (busy) return;
    setBusy(true);
    showBanner(t('testing'), '');
    try {
      const values = readFormValues();
      const res = await rpc('testConnection', {
        proxyUrl: values.proxyUrl,
        targetUrl: currentState?.config?.targetUrl,
      });
      const tr = res.testResult;
      if (tr.authBlocked === 'PLAINTEXT_NOT_ALLOWED') {
        showBanner(t('plaintextNotAllowed'), 'warn');
        return;
      }
      if (tr.authBlocked === 'PLAINTEXT_DECLINED') {
        showBanner(t('authCancel'), 'warn');
        return;
      }
      if (tr.authBlocked === 'AUTH_STALE') {
        showBanner(t('authStale'), 'warn');
        return;
      }
      showBanner(tr.reachable ? (tr.message || 'OK') : (tr.error || 'Connection failed'), tr.reachable ? 'ok' : 'err');
    } catch (err) {
      showBanner(err.message, 'err');
    } finally {
      setBusy(false);
    }
  };

  $('clearPasswordBtn').onclick = async () => {
    if (busy) return;
    setBusy(true);
    try {
      await clearPassword();
      showBanner(t('passwordCleared'), 'ok');
    } catch (err) {
      showBanner(err.message, 'err');
    } finally {
      setBusy(false);
    }
  };

  $('autoEnable').addEventListener('change', async () => {
    const enabled = $('autoEnable').checked;
    if (busy) {
      $('autoEnable').checked = !enabled;
      return;
    }
    if (enabled && !composeProxyUrl()) {
      $('autoEnable').checked = false;
      showBanner(t('hostRequired'), 'err');
      return;
    }
    setBusy(true);
    showBanner(t('applying'), '');
    try {
      await saveConfigWithCredential(readFormValues());
      const res = await rpc('setAutoEnable', { enabled });
      renderState(res);
      showBanner(enabled ? t('autoOn') : t('autoOff'), 'ok');
    } catch (err) {
      $('autoEnable').checked = !enabled;
      showBanner(err.message, 'err');
    } finally {
      setBusy(false);
    }
  });

  $('http1Compat').addEventListener('change', async () => {
    try {
      const res = await saveConfigWithCredential(readFormValues());
      renderState({ config: res.config, system: currentState?.system });
    } catch {
      // ignore inline save errors
    }
  });

  // Scrollbar visibility helper per Cindy panel spec
  let scrollHideTimer = null;
  $('wrap').addEventListener('scroll', () => {
    $('wrap').classList.add('is-scrolling');
    clearTimeout(scrollHideTimer);
    scrollHideTimer = setTimeout(() => {
      $('wrap').classList.remove('is-scrolling');
    }, 2000);
  });

  void loadInitial();
})();
