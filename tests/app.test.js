'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const {
  AppError,
  b64urlEncode,
  b64urlDecode,
  importAesKey,
  encryptJson,
  decryptJson,
  buildSyncCode,
  parseSyncCode,
  isValidStoredItem,
  trimHistory,
  MAX_ITEMS,
  MAX_TEXT_BYTES,
  MAX_STORE_BYTES
} = require('../app.js');

const randomKey = () => importAesKey(crypto.getRandomValues(new Uint8Array(32)));

test('b64url 编码是 URL 安全的且可无损还原', () => {
  const bytes = new Uint8Array(256);
  for (let i = 0; i < bytes.length; i++) bytes[i] = i;

  const encoded = b64urlEncode(bytes);
  assert.match(encoded, /^[A-Za-z0-9_-]+$/);
  assert.deepEqual(new Uint8Array(b64urlDecode(encoded)), bytes);
  assert.equal(b64urlEncode(new Uint8Array([0xfb, 0xff, 0xbf])), '-_-_');
});

test('同步码可以生成、解析并拒绝格式错误的输入', () => {
  const gistId = '0123456789abcdef0123456789abcdef';
  const keyB64 = b64urlEncode(new Uint8Array(32).fill(7));
  const code = buildSyncCode(gistId, keyB64);

  assert.equal(code, 'nc1.' + gistId + '.' + keyB64);
  assert.deepEqual(parseSyncCode(code), { gistId, keyB64 });
  assert.deepEqual(parseSyncCode('  \n' + code.replace(gistId, gistId.toUpperCase()) + '\r\n'), { gistId, keyB64 });

  assert.equal(parseSyncCode(''), null);
  assert.equal(parseSyncCode(null), null);
  assert.equal(parseSyncCode('nc2.' + gistId + '.' + keyB64), null);
  assert.equal(parseSyncCode('nc1.0123456789abcde.' + keyB64), null);
  assert.equal(parseSyncCode('nc1.zzzz456789abcdef0123456789abcdef.' + keyB64), null);
  assert.equal(parseSyncCode('nc1.' + gistId + '.' + keyB64.slice(0, 42)), null);
  assert.equal(parseSyncCode('nc1.' + gistId + '.' + keyB64 + 'A'), null);
});

test('加密内容能用同一把密钥解开，且每次密文不同', async () => {
  const key = await randomKey();
  const payload = {
    v: 1,
    items: [{ id: 'a1', deviceId: 'd1', deviceLabel: 'Windows 电脑', ts: 1700000000000, text: '你好，世界 👋\n第二行' }]
  };

  const c1 = await encryptJson(key, payload);
  const c2 = await encryptJson(key, payload);
  assert.notEqual(c1, c2);
  assert.equal(JSON.parse(c1).v, 1);
  assert.deepEqual(await decryptJson(key, c1), payload);
});

test('密文被篡改、密钥不匹配或格式错误时给出明确错误', async () => {
  const key = await randomKey();
  const text = await encryptJson(key, { v: 1, items: [] });

  const tampered = JSON.parse(text);
  const ct = b64urlDecode(tampered.ct);
  ct[0] ^= 0x01;
  tampered.ct = b64urlEncode(ct);
  await assert.rejects(
    () => decryptJson(key, JSON.stringify(tampered)),
    (e) => e instanceof AppError && e.code === '' && /解密失败/.test(e.message)
  );

  const otherKey = await randomKey();
  await assert.rejects(
    () => decryptJson(otherKey, text),
    (e) => e instanceof AppError && /解密失败/.test(e.message)
  );

  await assert.rejects(() => decryptJson(key, '不是 JSON'), /格式不正确/);
  await assert.rejects(() => decryptJson(key, JSON.stringify({ v: 2, iv: 'x', ct: 'y' })), /格式不正确/);
});

test('云端条目校验只接受字段类型正确的记录', () => {
  assert.equal(isValidStoredItem({ id: 'a', text: '', ts: 0 }), true);
  assert.equal(isValidStoredItem({ id: 'a', text: 'x', ts: 1700000000000, deviceId: 'd', deviceLabel: '手机' }), true);

  assert.equal(isValidStoredItem(null), false);
  assert.equal(isValidStoredItem({ id: '', text: 'x', ts: 1 }), false);
  assert.equal(isValidStoredItem({ id: 'a'.repeat(129), text: 'x', ts: 1 }), false);
  assert.equal(isValidStoredItem({ id: 'a', text: 'x' }), false);
  assert.equal(isValidStoredItem({ id: 'a', text: 'x', ts: NaN }), false);
  assert.equal(isValidStoredItem({ id: 'a', text: 'x', ts: Infinity }), false);
  assert.equal(isValidStoredItem({ id: 'a', text: 'x', ts: 1, deviceId: 5 }), false);
  assert.equal(isValidStoredItem({ id: 'a', text: 'x', ts: 1, deviceLabel: {} }), false);
});

test('历史裁剪保留最新的条目并限制条数', () => {
  const small = Array.from({ length: 25 }, (_, i) => ({ id: 'id' + i, text: 't' + i, ts: i }));
  const trimmed = trimHistory(small);
  assert.equal(trimmed.length, MAX_ITEMS);
  assert.deepEqual(trimmed.map((it) => it.id), small.slice(0, MAX_ITEMS).map((it) => it.id));
  assert.deepEqual(trimHistory([]), []);
});

test('历史裁剪按云端密文体积上限截断', () => {
  const bigText = 'x'.repeat(MAX_TEXT_BYTES);
  const big = Array.from({ length: 5 }, (_, i) => ({ id: 'big' + i, text: bigText, ts: i }));

  const trimmed = trimHistory(big);
  assert.ok(trimmed.length >= 1 && trimmed.length < big.length);
  assert.deepEqual(trimmed.map((it) => it.id), big.slice(0, trimmed.length).map((it) => it.id));
  assert.ok(Buffer.byteLength(JSON.stringify({ v: 1, items: trimmed })) <= MAX_STORE_BYTES);
  assert.ok(Buffer.byteLength(JSON.stringify({ v: 1, items: big.slice(0, trimmed.length + 1) })) > MAX_STORE_BYTES);
});
