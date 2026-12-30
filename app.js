'use strict';

/*
 * 贴贴云剪贴板（网页版）
 * 存储：用户自己 GitHub 账号下的一个秘密 Gist（免费）
 * 加密：AES-256-GCM，密钥只存在于各设备的浏览器（在同步码里）和内存中
 */

const API = 'https://api.github.com';
const FILE_NAME = 'nearclip-clip.json';
const GIST_DESC = '贴贴云剪贴板（端到端加密）· 请勿删除，删除后网页将无法同步';
const SYNC_PREFIX = 'nc1';
const STORE_KEY = 'nearclip.cloud.v1';
const POLL_MS = 3000;
const MAX_ITEMS = 20;
const MAX_TEXT_BYTES = 128 * 1024;
const MAX_STORE_BYTES = 400 * 1024;
const AAD = new TextEncoder().encode('nearclip-cloud-v1');

const encoder = new TextEncoder();
const decoder = new TextDecoder();

class AppError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'AppError';
    this.code = code || '';
  }
}

/* ---------------- 纯函数：编码 / 加密 / 同步码 / 历史裁剪 ---------------- */

function b64urlEncode(bytes) {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(str) {
  let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function importAesKey(rawBytes) {
  return crypto.subtle.importKey('raw', rawBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function encryptJson(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: AAD },
    key,
    encoder.encode(JSON.stringify(obj))
  );
  return JSON.stringify({ v: 1, iv: b64urlEncode(iv), ct: b64urlEncode(new Uint8Array(cipher)) });
}

async function decryptJson(key, text) {
  let env;
  try {
    env = JSON.parse(text);
  } catch (e) {
    throw new AppError('云端内容格式不正确。');
  }
  if (!env || env.v !== 1 || typeof env.iv !== 'string' || typeof env.ct !== 'string') {
    throw new AppError('云端内容格式不正确。');
  }
  let plain;
  try {
    plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64urlDecode(env.iv), additionalData: AAD },
      key,
      b64urlDecode(env.ct)
    );
  } catch (e) {
    throw new AppError('解密失败：同步码和这个剪贴板不匹配（或内容被改过）。');
  }
  try {
    return JSON.parse(decoder.decode(plain));
  } catch (e) {
    throw new AppError('云端内容已损坏。');
  }
}

function buildSyncCode(gistId, keyB64) {
  return SYNC_PREFIX + '.' + gistId + '.' + keyB64;
}

function parseSyncCode(raw) {
  const s = String(raw || '').trim();
  return parseSyncCodeParts(s);
}

function parseSyncCodeParts(s) {
  const m = /^nc1\.([0-9a-f]{16,64})\.([A-Za-z0-9_-]{43})$/i.exec(s);
  if (!m) return null;
  return { gistId: m[1].toLowerCase(), keyB64: m[2] };
}

function isValidStoredItem(it) {
  return !!it && typeof it.id === 'string' && it.id.length > 0 && it.id.length <= 128 &&
    typeof it.text === 'string' && typeof it.ts === 'number' && isFinite(it.ts) &&
    (it.deviceId === undefined || typeof it.deviceId === 'string') &&
    (it.deviceLabel === undefined || typeof it.deviceLabel === 'string');
}

function trimHistory(items) {
  const out = [];
  let total = encoder.encode('{"v":1,"items":[]}').length;
  for (const it of items) {
    if (out.length >= MAX_ITEMS) break;
    const size = encoder.encode(JSON.stringify(it)).length + 1;
    if (total + size > MAX_STORE_BYTES) break;
    out.push(it);
    total += size;
  }
  return out;
}

/* ---------------- 页面逻辑 ---------------- */

async function init() {
  const $ = (id) => document.getElementById(id);
  const el = {
    status: $('status'), alert: $('alert'),
    setup: $('setup'), tokenInput: $('tokenInput'), tokenSave: $('tokenSave'),
    tokenStep: $('tokenStep'), tokenSaved: $('tokenSaved'), tokenSavedText: $('tokenSavedText'),
    changeTokenBtn: $('changeTokenBtn'), changeTokenBtn2: $('changeTokenBtn2'),
    stepConnect: $('stepConnect'), createBtn: $('createBtn'), syncInput: $('syncInput'), joinBtn: $('joinBtn'),
    syncReveal: $('syncReveal'), syncCodeText: $('syncCodeText'), syncCopyBtn: $('syncCopyBtn'), syncDoneBtn: $('syncDoneBtn'),
    main: $('main'), sendBtn: $('sendBtn'), refreshBtn: $('refreshBtn'), autoWrite: $('autoWrite'),
    deviceInfo: $('deviceInfo'), count: $('count'), history: $('history'), empty: $('empty'),
    showSyncBtn: $('showSyncBtn'), syncAgain: $('syncAgain'), syncCodeText2: $('syncCodeText2'),
    syncCopyBtn2: $('syncCopyBtn2'), clearRemoteBtn: $('clearRemoteBtn'), resetBtn: $('resetBtn'),
    manualBox: $('manualBox'), manualInput: $('manualInput'), manualSendBtn: $('manualSendBtn'),
    manualCount: $('manualCount'),
    toast: $('toast')
  };

  const secure = typeof crypto !== 'undefined' && !!crypto.subtle && window.isSecureContext;
  if (!secure) {
    setStatus('err', '无法使用');
    showAlert('当前页面无法使用加密功能：请通过 GitHub Pages 的 https:// 网址打开（或本机 http://localhost 调试）。');
    return;
  }

  const state = {
    token: '', gistId: '', keyB64: '', deviceId: '', autoWrite: true,
    key: null, history: [], seen: new Set(), version: null,
    baselineDone: false, polling: false, busy: false, connected: false, lastOnline: false,
    writing: false, writeSeq: 0, failCount: 0, nextPollAt: 0, lastSyncTs: 0, authAlert: false
  };
  let highlightId = '';
  let lastErrMsg = '';
  let toastTimer = 0;
  const deviceLabel = detectDeviceLabel();

  /* ---------- 基础 UI ---------- */

  function setStatus(kind, text) {
    el.status.className = 'pill ' + kind;
    el.status.textContent = text;
    el.status.title = '';
  }

  function toast(msg, kind) {
    el.toast.textContent = msg;
    el.toast.className = 'toast show' + (kind ? ' ' + kind : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.toast.className = 'toast'; }, 3600);
  }

  function showAlert(msg, kind) {
    el.alert.textContent = msg;
    el.alert.className = 'alert ' + (kind || 'err');
    el.alert.hidden = false;
  }

  function clearAlert() {
    el.alert.hidden = true;
    el.alert.textContent = '';
  }

  /* ---------- 本机存储 ---------- */

  function persist() {
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify({
        token: state.token, gistId: state.gistId, keyB64: state.keyB64,
        deviceId: state.deviceId, autoWrite: state.autoWrite
      }));
    } catch (e) {
      showAlert('浏览器禁止了本地存储（可能是隐私模式），刷新后需要重新填写令牌。');
    }
  }

  function load() {
    let raw = null;
    try { raw = JSON.parse(localStorage.getItem(STORE_KEY) || 'null'); } catch (e) { raw = null; }
    if (raw && typeof raw === 'object') {
      if (typeof raw.token === 'string') state.token = raw.token;
      if (typeof raw.gistId === 'string') state.gistId = raw.gistId;
      if (typeof raw.keyB64 === 'string') state.keyB64 = raw.keyB64;
      if (typeof raw.deviceId === 'string') state.deviceId = raw.deviceId;
      state.autoWrite = raw.autoWrite !== false;
    }
    if (!state.deviceId) {
      state.deviceId = newId();
      persist();
    }
  }

  function newId() {
    if (crypto.randomUUID) return crypto.randomUUID();
    const b = crypto.getRandomValues(new Uint8Array(16));
    return b64urlEncode(b);
  }

  function detectDeviceLabel() {
    const ua = navigator.userAgent || '';
    if (/Android/i.test(ua)) return 'Android 手机';
    if (/iPhone|iPad|iPod/i.test(ua)) return 'iPhone / iPad';
    if (/Windows/i.test(ua)) return 'Windows 电脑';
    if (/Macintosh|Mac OS X/i.test(ua)) return 'Mac 电脑';
    if (/Linux/i.test(ua)) return 'Linux 设备';
    return '浏览器设备';
  }

  /* ---------- GitHub API ---------- */

  function authHeaders(extra) {
    return Object.assign({
      'Accept': 'application/vnd.github+json',
      'Authorization': 'Bearer ' + state.token,
      'X-GitHub-Api-Version': '2022-11-28'
    }, extra || {});
  }

  async function gh(path, opts) {
    const o = opts || {};
    try {
      // no-cache：每次都向 GitHub 重新验证，浏览器会自动带上 ETag 做条件请求
      // （内容没变时返回 304，不计入 GitHub 的限额；有变化时立刻拿到新内容，不会被缓存拖慢）
      return await fetch(API + path, {
        method: o.method || 'GET',
        headers: authHeaders(o.headers),
        body: o.body,
        cache: o.cache || 'no-cache'
      });
    } catch (e) {
      throw new AppError('网络不通：连不上 GitHub，请检查网络后再试。');
    }
  }

  async function throwHttpError(res) {
    let msg = '';
    try {
      const j = await res.json();
      if (j && j.message) msg = j.message;
    } catch (e) { /* 忽略非 JSON 响应 */ }
    if (res.status === 401) throw new AppError('令牌无效或已过期，请到「设置 → 更换令牌（保留同步码）」重新填写。', 'auth');
    if (res.status === 404) throw new AppError('找不到这个剪贴板（Gist 可能被删除了，或令牌没有 Gists 权限）。');
    if (res.status === 403 && /rate limit/i.test(msg)) throw new AppError('触发了 GitHub 的频率限制，请过几分钟再试。');
    if (res.status === 403) throw new AppError('GitHub 拒绝访问（403）。请确认令牌已开启 Gists 的 Read and write 权限。' + (msg ? '（' + msg + '）' : ''));
    if (res.status === 422) throw new AppError('GitHub 拒绝了请求：' + (msg || '内容不符合要求'));
    throw new AppError('GitHub 返回错误 ' + res.status + (msg ? '：' + msg : ''));
  }

  async function verifyToken(token) {
    let res;
    try {
      res = await fetch(API + '/user', {
        headers: {
          'Accept': 'application/vnd.github+json',
          'Authorization': 'Bearer ' + token,
          'X-GitHub-Api-Version': '2022-11-28'
        }
      });
    } catch (e) {
      throw new AppError('网络不通：连不上 GitHub，请检查网络后再试。');
    }
    if (res.status === 401) throw new AppError('令牌无效或已过期，请检查是否复制完整。');
    if (!res.ok) throw new AppError('验证令牌失败（' + res.status + '）。');
    const user = await res.json();
    return (user && user.login) || '';
  }

  async function createGist(key) {
    const content = await encryptJson(key, { v: 1, items: [] });
    const res = await gh('/gists', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        description: GIST_DESC,
        public: false,
        files: { [FILE_NAME]: { content: content } }
      })
    });
    if (!res.ok) await throwHttpError(res);
    const gist = await res.json();
    if (!gist || !gist.id) throw new AppError('创建失败：GitHub 没有返回剪贴板编号。');
    return gist.id;
  }

  async function readItems(key, gist) {
    const file = gist && gist.files && gist.files[FILE_NAME];
    if (!file) throw new AppError('这个 Gist 里没有剪贴板文件（可能被改过），请换一个同步码。');
    let content = file.content;
    if (file.truncated && file.raw_url) {
      let r;
      try {
        r = await fetch(file.raw_url, { headers: { 'Authorization': 'Bearer ' + state.token } });
      } catch (e) {
        throw new AppError('网络不通：无法下载云端内容。');
      }
      if (!r.ok) await throwHttpError(r);
      content = await r.text();
    }
    const data = await decryptJson(key, content);
    if (!data || !Array.isArray(data.items)) throw new AppError('云端剪贴板内容格式不正确。');
    return data.items.filter(isValidStoredItem);
  }

  async function fetchRemote(key, opts) {
    const res = await gh('/gists/' + state.gistId, { cache: opts && opts.cache });
    if (res.status === 304) return { unchanged: true };
    if (!res.ok) await throwHttpError(res);
    const gist = await res.json();
    const items = await readItems(key, gist);
    const version = (gist.history && gist.history[0] && gist.history[0].version) || gist.updated_at || '';
    return { unchanged: false, version: version, items: items };
  }

  async function patchItems(key, items) {
    const content = await encryptJson(key, { v: 1, items: items });
    const res = await gh('/gists/' + state.gistId, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ files: { [FILE_NAME]: { content: content } } })
    });
    if (!res.ok) await throwHttpError(res);
    const gist = await res.json().catch(() => null);
    return (gist && gist.history && gist.history[0] && gist.history[0].version) || '';
  }

  /* ---------- 同步 ---------- */

  function markOnline() {
    state.lastOnline = true;
    state.failCount = 0;
    state.nextPollAt = 0;
    state.lastSyncTs = Date.now();
    if (state.authAlert) {
      state.authAlert = false;
      clearAlert();
    }
    lastErrMsg = '';
    setStatus('ok', '已连接');
    el.status.title = '网页处于前台时每 3 秒自动检查一次新内容';
    updateDeviceInfo();
  }

  function markOffline(e) {
    state.lastOnline = false;
    const msg = (e && e.message) ? e.message : '同步失败';
    state.failCount++;
    const waitMs = Math.min(POLL_MS * Math.pow(2, Math.min(state.failCount, 5)), 60000);
    state.nextPollAt = Date.now() + waitMs;
    setStatus('err', '同步出错');
    el.status.title = msg + '（' + Math.round(waitMs / 1000) + ' 秒后自动重试）';
    if (e && e.code === 'auth') {
      state.authAlert = true;
      showAlert(msg + ' 重新填好令牌后会自动恢复同步，云端内容不会丢失。');
    }
    if (msg !== lastErrMsg) {
      lastErrMsg = msg;
      toast(msg, 'err');
    }
  }

  async function poll(force) {
    if (!state.connected || state.polling || state.writing) return false;
    if (!force && document.visibilityState === 'hidden') return false;
    if (!force && navigator.onLine === false) return false;
    if (!force && Date.now() < state.nextPollAt) return false;
    state.polling = true;
    const seq = state.writeSeq;
    try {
      const r = await fetchRemote(state.key);
      // 等待响应期间本机写入过（或已断开），这份结果可能过期，直接丢弃
      if (!state.connected || seq !== state.writeSeq) return false;
      if (r.unchanged) { markOnline(); return false; }
      if (r.version && r.version === state.version) { markOnline(); return false; }
      state.version = r.version || state.version;
      markOnline();
      applyItems(r.items);
      return true;
    } catch (e) {
      if (state.connected) markOffline(e);
      return false;
    } finally {
      state.polling = false;
    }
  }

  function applyItems(items) {
    const fresh = [];
    for (const it of items) {
      if (state.seen.has(it.id)) continue;
      state.seen.add(it.id);
      // 首次载入（刚连接 / 刚刷新页面）只记下已有内容，不自动写入剪贴板，避免把旧内容翻出来
      if (state.baselineDone && it.deviceId !== state.deviceId) fresh.push(it);
    }
    state.baselineDone = true;
    state.history = items;
    render();
    if (fresh.length) deliverNew(fresh);
  }

  async function deliverNew(fresh) {
    const sorted = fresh.slice().sort((a, b) => a.ts - b.ts);
    const latest = sorted[sorted.length - 1];
    const who = latest.deviceLabel || '另一台设备';
    const extra = fresh.length > 1 ? '（共 ' + fresh.length + ' 条新内容，取最新一条）' : '';
    highlightId = latest.id;
    render();
    if (!state.autoWrite) {
      toast('收到来自「' + who + '」的新内容' + extra + '，点「复制」获取');
      return;
    }
    try {
      await navigator.clipboard.writeText(latest.text);
      toast('已收到来自「' + who + '」的新内容，并写入本机剪贴板 ✓' + extra, 'ok');
    } catch (e) {
      toast('收到来自「' + who + '」的新内容' + extra + '，浏览器不允许自动写入，请点「复制」');
    }
  }

  function setSendButtonsBusy(busy) {
    el.sendBtn.disabled = busy;
    el.sendBtn.textContent = busy ? '发送中…' : '📤 发送本机剪贴板';
    el.manualSendBtn.disabled = busy;
    el.manualSendBtn.textContent = busy ? '发送中…' : '发送这段文字';
  }

  function showManual(msg) {
    el.manualBox.open = true;
    if (msg) toast(msg, 'err');
    try { el.manualInput.focus(); } catch (e) { /* 忽略 */ }
  }

  function updateManualCount() {
    const bytes = encoder.encode(el.manualInput.value).length;
    if (!bytes) {
      el.manualCount.textContent = '';
      el.manualCount.className = 'hint manual-count';
      return;
    }
    const size = bytes < 1024 ? bytes + ' 字节' : (bytes / 1024).toFixed(1) + ' KB';
    el.manualCount.textContent = size + ' / 128 KB';
    el.manualCount.className = 'hint manual-count' + (bytes > MAX_TEXT_BYTES ? ' over' : '');
  }

  async function pushText(text) {
    if (encoder.encode(text).length > MAX_TEXT_BYTES) {
      throw new AppError('内容太大（超过 128 KB）。云剪贴板只适合文字，大文件请走贴贴的蓝牙 / USB。');
    }
    state.writing = true;
    try {
      // 用 reload 绕过缓存，确保拿到云端最新内容再合并写入，尽量保留另一台设备刚发的内容
      const remote = await fetchRemote(state.key, { cache: 'reload' });
      const items = remote.items;
      if (remote.version) state.version = remote.version;
      if (!state.baselineDone) {
        items.forEach((it) => state.seen.add(it.id));
        state.baselineDone = true;
      }

      const newest = items[0];
      if (newest && newest.text === text) {
        state.history = items;
        render();
        return 'duplicate';
      }

      const item = { id: newId(), deviceId: state.deviceId, deviceLabel: deviceLabel, ts: Date.now(), text: text };
      const next = trimHistory([item].concat(items));
      state.writeSeq++;
      const version = await patchItems(state.key, next);
      if (version) state.version = version;
      state.seen.add(item.id);
      state.history = next;
      highlightId = item.id;
      render();
      markOnline();
      return 'sent';
    } finally {
      state.writing = false;
    }
  }

  async function onSend() {
    if (state.busy) return;
    state.busy = true;
    setSendButtonsBusy(true);
    try {
      let text;
      try {
        text = await navigator.clipboard.readText();
      } catch (e) {
        showManual('无法读取本机剪贴板：请在浏览器提示里选择“允许”，或把文字粘贴到手动输入框发送。');
        return;
      }
      if (!text) throw new AppError('本机剪贴板里没有文字内容。');
      const result = await pushText(text);
      toast(result === 'duplicate' ? '云端最新一条已经是这段文字，无需重复发送' : '已发送到云端剪贴板 ✓', result === 'duplicate' ? '' : 'ok');
    } catch (e) {
      const msg = (e && e.message) ? e.message : String(e);
      toast(msg, 'err');
      if (!(e instanceof AppError)) console.error(e);
    } finally {
      state.busy = false;
      setSendButtonsBusy(false);
    }
  }

  async function onManualSend() {
    if (state.busy) return;
    const text = el.manualInput.value;
    if (!text) {
      toast('请先输入或粘贴要发送的文字', 'err');
      el.manualInput.focus();
      return;
    }
    state.busy = true;
    setSendButtonsBusy(true);
    try {
      const result = await pushText(text);
      toast(result === 'duplicate' ? '云端最新一条已经是这段文字，无需重复发送' : '已发送到云端剪贴板 ✓', result === 'duplicate' ? '' : 'ok');
      el.manualInput.value = '';
      updateManualCount();
    } catch (e) {
      const msg = (e && e.message) ? e.message : String(e);
      toast(msg, 'err');
      if (!(e instanceof AppError)) console.error(e);
    } finally {
      state.busy = false;
      setSendButtonsBusy(false);
    }
  }

  async function onCopyItem(it) {
    const ok = await copyText(it.text);
    toast(ok ? '已复制到本机剪贴板 ✓' : '复制失败：请点一下文字展开后长按手动复制', ok ? 'ok' : 'err');
    return ok;
  }

  async function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (e) { /* 尝试下面的兜底方案 */ }
    }
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '0';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      ta.setSelectionRange(0, text.length);
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch (e) {
      return false;
    }
  }

  /* ---------- 渲染 ---------- */

  function formatClock(ts) {
    const d = new Date(ts);
    const pad = (n) => (n < 10 ? '0' + n : '' + n);
    return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }

  function updateDeviceInfo() {
    const parts = ['本机：' + deviceLabel, '网页开着时每 3 秒自动检查新内容'];
    if (state.lastSyncTs) parts.push('上次检查 ' + formatClock(state.lastSyncTs));
    el.deviceInfo.textContent = parts.join(' · ');
  }

  function formatTime(ts) {
    const d = new Date(ts);
    const now = new Date();
    const pad = (n) => (n < 10 ? '0' + n : '' + n);
    const hm = pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
    const sameDay = d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate();
    return sameDay ? '今天 ' + hm : (d.getMonth() + 1) + '月' + d.getDate() + '日 ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  }

  function render() {
    el.count.textContent = state.history.length ? '（' + state.history.length + ' 条）' : '';
    el.empty.hidden = state.history.length > 0;
    el.history.textContent = '';
    for (const it of state.history) {
      const mine = it.deviceId === state.deviceId;
      const li = document.createElement('li');
      li.className = 'item' + (mine ? ' mine' : '') + (it.id === highlightId ? ' fresh' : '');
      li.dataset.id = it.id;

      const meta = document.createElement('div');
      meta.className = 'meta';
      const who = document.createElement('span');
      who.className = 'who';
      who.textContent = mine ? '本机' : (it.deviceLabel || '其他设备');
      const time = document.createElement('span');
      time.className = 'time';
      time.textContent = formatTime(it.ts);
      meta.appendChild(who);
      meta.appendChild(time);

      const body = document.createElement('div');
      body.className = 'text';
      body.textContent = it.text;
      body.title = '点击展开 / 收起';
      body.addEventListener('click', () => body.classList.toggle('open'));

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn small copy';
      btn.textContent = '复制';
      btn.addEventListener('click', async () => {
        const ok = await onCopyItem(it);
        if (!ok) return;
        btn.textContent = '已复制 ✓';
        setTimeout(() => { if (btn.isConnected) btn.textContent = '复制'; }, 1500);
      });

      li.appendChild(meta);
      li.appendChild(body);
      li.appendChild(btn);
      el.history.appendChild(li);
    }
    highlightId = '';
  }

  /* ---------- 进入主界面 ---------- */

  function enterMain() {
    clearAlert();
    el.setup.hidden = true;
    el.main.hidden = false;
    state.history = [];
    state.seen = new Set();
    state.version = null;
    state.baselineDone = false;
    state.connected = true;
    state.failCount = 0;
    state.nextPollAt = 0;
    state.lastSyncTs = 0;
    state.authAlert = false;
    state.writing = false;
    state.writeSeq++;
    highlightId = '';
    lastErrMsg = '';
    el.autoWrite.checked = state.autoWrite;
    updateDeviceInfo();
    setStatus('busy', '连接中…');
    render();
    poll(true);
  }

  /* ---------- 配置流程 ---------- */

  function showTokenSaved(login) {
    el.tokenStep.hidden = true;
    el.tokenSaved.hidden = false;
    el.tokenSavedText.textContent = login ? '✓ 令牌已保存 · 当前登录 @' + login : '✓ 令牌已保存';
  }

  function showConnectStep() {
    el.stepConnect.hidden = false;
    el.syncReveal.hidden = true;
  }

  // 已经有同步码（Gist + 密钥）时，验证完令牌直接回到主界面
  async function resumeAfterToken() {
    if (!state.gistId || !state.keyB64) return false;
    try {
      state.key = await importAesKey(b64urlDecode(state.keyB64));
    } catch (e) {
      return false;
    }
    persist();
    enterMain();
    return true;
  }

  function backToTokenStep() {
    state.connected = false;
    state.writeSeq++;
    el.main.hidden = true;
    el.setup.hidden = false;
    el.tokenStep.hidden = false;
    el.tokenSaved.hidden = true;
    el.stepConnect.hidden = true;
    el.syncReveal.hidden = true;
    el.tokenInput.value = '';
    clearAlert();
    setStatus('idle', '未连接');
    el.tokenInput.focus();
  }

  el.tokenSave.addEventListener('click', async () => {
    const token = el.tokenInput.value.trim();
    if (!token) {
      showAlert('请先粘贴令牌。');
      return;
    }
    el.tokenSave.disabled = true;
    el.tokenSave.textContent = '验证中…';
    try {
      const login = await verifyToken(token);
      state.token = token;
      persist();
      el.tokenInput.value = '';
      clearAlert();
      if (await resumeAfterToken()) return;
      showTokenSaved(login);
      showConnectStep();
    } catch (e) {
      showAlert((e && e.message) || '验证失败');
    } finally {
      el.tokenSave.disabled = false;
      el.tokenSave.textContent = '验证并保存';
    }
  });

  el.changeTokenBtn.addEventListener('click', () => backToTokenStep());

  // 旧令牌先保留在本地，直到新令牌验证通过；中途放弃或刷新页面仍可继续使用
  el.changeTokenBtn2.addEventListener('click', () => backToTokenStep());

  el.createBtn.addEventListener('click', async () => {
    if (state.busy) return;
    state.busy = true;
    el.createBtn.disabled = true;
    el.createBtn.textContent = '创建中…';
    try {
      const keyB64 = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
      const key = await importAesKey(b64urlDecode(keyB64));
      state.version = null;
      const gistId = await createGist(key);
      state.key = key;
      state.keyB64 = keyB64;
      state.gistId = gistId;
      persist();
      el.syncCodeText.textContent = buildSyncCode(gistId, keyB64);
      el.stepConnect.hidden = true;
      el.syncReveal.hidden = false;
      clearAlert();
    } catch (e) {
      showAlert((e && e.message) || '创建失败');
    } finally {
      state.busy = false;
      el.createBtn.disabled = false;
      el.createBtn.textContent = '新建剪贴板';
    }
  });

  el.syncCopyBtn.addEventListener('click', async () => {
    const ok = await copyText(el.syncCodeText.textContent);
    toast(ok ? '同步码已复制，请把它发到另一台设备（可用任意方式，只需一次）' : '复制失败，请长按上面的同步码手动复制', ok ? 'ok' : 'err');
  });

  el.syncDoneBtn.addEventListener('click', () => {
    enterMain();
  });

  el.joinBtn.addEventListener('click', async () => {
    if (state.busy) return;
    const parsed = parseSyncCode(el.syncInput.value);
    if (!parsed) {
      showAlert('同步码格式不对：应以 nc1. 开头，请整串复制，不要漏字符。');
      return;
    }
    state.busy = true;
    el.joinBtn.disabled = true;
    el.joinBtn.textContent = '连接中…';
    const prev = { gistId: state.gistId, key: state.key, keyB64: state.keyB64 };
    try {
      const key = await importAesKey(b64urlDecode(parsed.keyB64));
      state.version = null;
      state.gistId = parsed.gistId;
      await fetchRemote(key); // 验证 Gist 存在且能用同步码解开
      state.key = key;
      state.keyB64 = parsed.keyB64;
      persist();
      el.syncInput.value = '';
      enterMain();
      toast('已连接云端剪贴板 ✓', 'ok');
    } catch (e) {
      state.gistId = prev.gistId;
      state.key = prev.key;
      state.keyB64 = prev.keyB64;
      showAlert((e && e.message) || '连接失败');
    } finally {
      state.busy = false;
      el.joinBtn.disabled = false;
      el.joinBtn.textContent = '连接';
    }
  });

  /* ---------- 主界面交互 ---------- */

  el.sendBtn.addEventListener('click', onSend);
  el.manualSendBtn.addEventListener('click', onManualSend);
  el.manualInput.addEventListener('input', updateManualCount);
  el.manualInput.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      onManualSend();
    }
  });

  el.refreshBtn.addEventListener('click', async () => {
    if (el.refreshBtn.disabled) return;
    if (state.busy || state.writing) {
      toast('正在处理，请稍候再试');
      return;
    }
    el.refreshBtn.disabled = true;
    try {
      const changed = await poll(true);
      if (!changed && state.lastOnline && !state.polling) toast('已是最新，暂时没有新内容');
    } finally {
      el.refreshBtn.disabled = false;
    }
  });

  el.autoWrite.addEventListener('change', () => {
    state.autoWrite = el.autoWrite.checked;
    persist();
  });

  el.showSyncBtn.addEventListener('click', () => {
    el.syncAgain.hidden = !el.syncAgain.hidden;
    if (!el.syncAgain.hidden) el.syncCodeText2.textContent = buildSyncCode(state.gistId, state.keyB64);
  });

  el.syncCopyBtn2.addEventListener('click', async () => {
    const ok = await copyText(el.syncCodeText2.textContent);
    toast(ok ? '同步码已复制' : '复制失败，请长按同步码手动复制', ok ? 'ok' : 'err');
  });

  el.clearRemoteBtn.addEventListener('click', async () => {
    if (!window.confirm('确定清空云端剪贴板里的全部历史吗？另一台设备也会同步看到空列表。')) return;
    if (state.busy || state.writing) {
      toast('正在处理，请稍候再试');
      return;
    }
    el.clearRemoteBtn.disabled = true;
    state.writing = true;
    state.writeSeq++;
    try {
      const version = await patchItems(state.key, []);
      if (version) state.version = version;
      state.history = [];
      highlightId = '';
      render();
      markOnline();
      toast('云端历史已清空', 'ok');
    } catch (e) {
      toast((e && e.message) || '清空失败', 'err');
    } finally {
      state.writing = false;
      el.clearRemoteBtn.disabled = false;
    }
  });

  el.resetBtn.addEventListener('click', () => {
    if (!window.confirm('断开并清除本机保存的令牌和同步码？云端剪贴板不会被删除，但需要重新配置才能再连上。')) return;
    try { localStorage.removeItem(STORE_KEY); } catch (e) { /* 忽略 */ }
    location.reload();
  });

  /* ---------- 启动 ---------- */

  load();
  el.autoWrite.checked = state.autoWrite;
  updateManualCount();

  setInterval(() => { if (state.connected) poll(false); }, POLL_MS);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && state.connected) poll(true);
  });
  window.addEventListener('online', () => { if (state.connected) poll(true); });
  window.addEventListener('offline', () => {
    if (!state.connected) return;
    state.lastOnline = false;
    setStatus('err', '网络已断开');
    el.status.title = '网络已断开，恢复后会自动重新同步';
  });

  if (state.token && state.gistId && state.keyB64) {
    try {
      state.key = await importAesKey(b64urlDecode(state.keyB64));
      enterMain();
    } catch (e) {
      state.key = null;
      state.gistId = '';
      state.keyB64 = '';
      persist();
      showAlert('本机保存的同步码已损坏，请重新配置。');
    }
  }

  if (!state.connected) {
    el.setup.hidden = false;
    setStatus('idle', '未连接');
    if (state.token) {
      showTokenSaved('');
      showConnectStep();
    } else {
      el.tokenInput.focus();
    }
  }
}

if (typeof document !== 'undefined') {
  const boot = () => { init().catch((e) => console.error(e)); };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
}

if (typeof module !== 'undefined' && module && module.exports) {
  module.exports = {
    AppError: AppError,
    b64urlEncode: b64urlEncode,
    b64urlDecode: b64urlDecode,
    importAesKey: importAesKey,
    encryptJson: encryptJson,
    decryptJson: decryptJson,
    buildSyncCode: buildSyncCode,
    parseSyncCode: parseSyncCode,
    isValidStoredItem: isValidStoredItem,
    trimHistory: trimHistory,
    MAX_ITEMS: MAX_ITEMS,
    MAX_TEXT_BYTES: MAX_TEXT_BYTES,
    MAX_STORE_BYTES: MAX_STORE_BYTES
  };
}
