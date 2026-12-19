// Safe handling of client records: import cleaning, secret detection, encrypted export.
// Runs in the browser and in Node 20+ (Web Crypto). No dependencies.
(function (root) {
  'use strict';
  const BAD_KEY = /^(__proto__|prototype|constructor)$/;
  const SECRET = /(sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(password|passwd|api[_ -]?key|client[_ -]?secret|token)\s*[:=]\s*[^\s,;]{4,})/i;
  const ITERATIONS = 600000;
  const MIN_PASSPHRASE = 12;

  // Plain copy of JSON-like data: no prototype keys, bounded depth and size.
  function clean(v, depth = 0) {
    if (depth > 8) return undefined;
    if (v === null || typeof v === 'boolean' || typeof v === 'number') return v;
    if (typeof v === 'string') return v.slice(0, 2000);
    if (Array.isArray(v)) return v.slice(0, 500).map((x) => clean(x, depth + 1)).filter((x) => x !== undefined);
    if (typeof v !== 'object') return undefined;
    const out = {};
    for (const k of Object.keys(v).slice(0, 100)) {
      if (BAD_KEY.test(k)) continue;
      const x = clean(v[k], depth + 1);
      if (x !== undefined) out[k] = x;
    }
    return out;
  }

  const hasSecret = (v) => typeof v === 'string' ? SECRET.test(v)
    : !!v && typeof v === 'object' && Object.values(v).some(hasSecret);
  const escapeHtml = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const b64 = (bytes) => { let s = ''; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000)); return btoa(s); };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  async function keyFrom(pass, salt, use) {
    const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITERATIONS }, material, { name: 'AES-GCM', length: 256 }, false, [use]);
  }
  async function encrypt(data, pass) {
    if (String(pass).length < MIN_PASSPHRASE) throw new Error('short passphrase');
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await keyFrom(pass, salt, 'encrypt'), new TextEncoder().encode(JSON.stringify(data)));
    return { format: 'client-vault', version: 1, salt: b64(salt), iv: b64(iv), data: b64(new Uint8Array(sealed)) };
  }
  // A wrong passphrase and a changed file both fail: AES-GCM authenticates the content.
  async function decrypt(file, pass) {
    if (!file || file.format !== 'client-vault' || file.version !== 1) throw new Error('unknown format');
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(file.iv) }, await keyFrom(pass, unb64(file.salt), 'decrypt'), unb64(file.data));
    return clean(JSON.parse(new TextDecoder().decode(plain)));
  }

  // Records rebuilt from known fields only.
  function sanitizeRecords(input) {
    const list = clean(input);
    if (!Array.isArray(list)) return [];
    const text = (v) => (typeof v === 'string' ? v : '');
    return list.filter((r) => r && typeof r === 'object' && text(r.name).trim())
      .map((r) => ({ name: text(r.name).slice(0, 120), stage: ['lead', 'onboarding', 'active'].includes(r.stage) ? r.stage : 'lead', note: text(r.note).slice(0, 500) }));
  }

  const api = { clean, hasSecret, escapeHtml, encrypt, decrypt, sanitizeRecords, MIN_PASSPHRASE };
  if (typeof module !== 'undefined') module.exports = api; else root.Vault = api;
})(this);
