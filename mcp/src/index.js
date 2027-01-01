// pinewell-vault-mcp — MCP server for a NodeWarden (Bitwarden-compatible) vault.
//
// Transport: MCP Streamable HTTP (JSON-RPC 2.0 over POST /mcp), bearer-token auth.
// The Worker logs in to the vault with the account API key (client_credentials),
// derives the master key from BW_MASTER_PASSWORD (PBKDF2), unwraps the user key,
// and decrypts ciphers server-side. Secrets live only as Worker secrets:
//   MCP_AUTH_TOKEN     bearer token MCP clients must present
//   BW_EMAIL           vault account email (KDF salt)
//   BW_CLIENT_ID       vault API key client_id (user.<uuid>)
//   BW_CLIENT_SECRET   vault API key client_secret
//   BW_MASTER_PASSWORD vault master password (decryption only, never sent)
// Var: VAULT_URL       e.g. https://pinewell-vault.talltower100.workers.dev
//
// list/search tools never return passwords; get_password / get_item with
// include_secrets=true are the explicit secret-revealing tools.

const SERVER_INFO = { name: "pinewell-vault-mcp", version: "1.0.0" };
const TYPE_NAMES = { 1: "login", 2: "secureNote", 3: "card", 4: "identity", 5: "sshKey", 6: "bankAccount", 7: "driversLicense", 8: "passport" };

// ---------- byte helpers ----------
const enc = new TextEncoder();
const dec = new TextDecoder();
function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a); out.set(b, a.length);
  return out;
}
function timingSafeEqual(a, b) {
  const x = enc.encode(String(a || "")), y = enc.encode(String(b || ""));
  if (x.length !== y.length) return false;
  let d = 0;
  for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}

// ---------- Bitwarden crypto (EncString type 2: AES-256-CBC + HMAC-SHA256) ----------
// Workers WebCrypto caps PBKDF2 at 100,000 iterations; Bitwarden defaults
// to 600,000. Pure-JS SHA-256/PBKDF2-HMAC-SHA256 for higher counts, with
// precomputed HMAC pad states so each iteration is two compressions.
const SHA256_K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
const SHA256_IV = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
const _w = new Uint32Array(64);
function sha256Compress(state, block, offset) {
  const w = _w;
  for (let i = 0; i < 16; i++) {
    const j = offset + i * 4;
    w[i] = (block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3];
  }
  for (let i = 16; i < 64; i++) {
    const x = w[i - 15], y = w[i - 2];
    const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
    const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
  }
  let a = state[0], b = state[1], c = state[2], d = state[3];
  let e = state[4], f = state[5], g = state[6], h = state[7];
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (S0 + maj) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0;
    d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  state[0] = (state[0] + a) | 0; state[1] = (state[1] + b) | 0;
  state[2] = (state[2] + c) | 0; state[3] = (state[3] + d) | 0;
  state[4] = (state[4] + e) | 0; state[5] = (state[5] + f) | 0;
  state[6] = (state[6] + g) | 0; state[7] = (state[7] + h) | 0;
}
function sha256PadState(padByte, keyBytes) {
  const block = new Uint8Array(64).fill(padByte);
  for (let i = 0; i < keyBytes.length; i++) block[i] ^= keyBytes[i];
  const state = new Uint32Array(SHA256_IV);
  sha256Compress(state, block, 0);
  return state;
}
// HMAC-SHA256 of a 32-byte message given precomputed pad states.
// Total length = 64 (pad block) + 32 = 96 bytes.
function hmac32(innerState, outerState, msg32, out) {
  const block = new Uint8Array(64);
  block.set(msg32);
  block[32] = 0x80;
  block[62] = 0x03; // bit length 96*8 = 768 = 0x0300
  const st = new Uint32Array(innerState);
  sha256Compress(st, block, 0);
  const inner = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    inner[i * 4] = st[i] >>> 24; inner[i * 4 + 1] = st[i] >>> 16;
    inner[i * 4 + 2] = st[i] >>> 8; inner[i * 4 + 3] = st[i];
  }
  block.fill(0);
  block.set(inner);
  block[32] = 0x80;
  block[62] = 0x03;
  const st2 = new Uint32Array(outerState);
  sha256Compress(st2, block, 0);
  for (let i = 0; i < 8; i++) {
    out[i * 4] = st2[i] >>> 24; out[i * 4 + 1] = st2[i] >>> 16;
    out[i * 4 + 2] = st2[i] >>> 8; out[i * 4 + 3] = st2[i];
  }
  return out;
}
async function sha256Bytes(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}
async function pbkdf2Js(password, salt, iterations, keyLen) {
  let keyBytes = enc.encode(password);
  if (keyBytes.length > 64) keyBytes = await sha256Bytes(keyBytes);
  const innerState = sha256PadState(0x36, keyBytes);
  const outerState = sha256PadState(0x5c, keyBytes);
  const saltBytes = enc.encode(salt);
  const out = new Uint8Array(keyLen);
  const blocks = Math.ceil(keyLen / 32);
  for (let blk = 1; blk <= blocks; blk++) {
    // U1 = HMAC(password, salt || INT32_BE(blk)) — general length, use subtle.
    const first = new Uint8Array(saltBytes.length + 4);
    first.set(saltBytes);
    first[saltBytes.length + 3] = blk;
    const hmacKey = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    let u = new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, first));
    const t = new Uint8Array(u);
    const next = new Uint8Array(32);
    for (let i = 1; i < iterations; i++) {
      hmac32(innerState, outerState, u, next);
      u.set(next);
      for (let j = 0; j < 32; j++) t[j] ^= u[j];
    }
    out.set(t.subarray(0, Math.min(32, keyLen - (blk - 1) * 32)), (blk - 1) * 32);
  }
  return out;
}
async function pbkdf2(password, salt, iterations, keyLen) {
  if (iterations > 100000) return pbkdf2Js(password, salt, iterations, keyLen);
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations }, key, keyLen * 8);
  return new Uint8Array(bits);
}
async function hkdfExpand(prk, info, length) {
  const key = await crypto.subtle.importKey("raw", prk, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const out = new Uint8Array(length);
  let prev = new Uint8Array(0), offset = 0, counter = 1;
  while (offset < length) {
    const input = concat(concat(prev, enc.encode(info)), new Uint8Array([counter++]));
    prev = new Uint8Array(await crypto.subtle.sign("HMAC", key, input));
    out.set(prev.subarray(0, Math.min(prev.length, length - offset)), offset);
    offset += prev.length;
  }
  return out;
}
async function hmac(keyBytes, data, hash = "SHA-256") {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, data));
}
function parseEncString(s) {
  const p = String(s).indexOf(".");
  if (p <= 0) throw new Error("invalid encrypted string");
  const type = Number(String(s).slice(0, p));
  const parts = String(s).slice(p + 1).split("|");
  if (type === 2 && parts.length === 3) return { iv: b64ToBytes(parts[0]), ct: b64ToBytes(parts[1]), mac: b64ToBytes(parts[2]) };
  if ((type === 0 || type === 1 || type === 4) && parts.length >= 2) return { iv: b64ToBytes(parts[0]), ct: b64ToBytes(parts[1]), mac: null };
  throw new Error("unsupported encryption type " + type);
}
async function decryptBytes(cipherString, encKey, macKey) {
  const { iv, ct, mac } = parseEncString(cipherString);
  if (mac && macKey) {
    const expected = await hmac(macKey, concat(iv, ct));
    if (!timingSafeEqual(bytesToB64(expected), bytesToB64(mac))) throw new Error("MAC mismatch (wrong master password?)");
  }
  const key = await crypto.subtle.importKey("raw", encKey, { name: "AES-CBC" }, false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv }, key, ct));
}
async function decryptStr(cipherString, keys) {
  if (!cipherString || typeof cipherString !== "string") return null;
  try { return dec.decode(await decryptBytes(cipherString, keys.enc, keys.mac)); }
  catch { return null; }
}
async function encryptStr(plain, keys) {
  if (plain == null || plain === "") return null;
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", keys.enc, { name: "AES-CBC" }, false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, key, enc.encode(String(plain))));
  const mac = await hmac(keys.mac, concat(iv, ct));
  return `2.${bytesToB64(iv)}|${bytesToB64(ct)}|${bytesToB64(mac)}`;
}
const looksEncrypted = (v) => typeof v === "string" && /^[0-9]+\.[A-Za-z0-9+/=]+\|/.test(v);

// ---------- vault session ----------
let session = null; // { accessToken, expiresAt, userKeys, email }
function missingConfig(env) {
  return ["MCP_AUTH_TOKEN", "BW_EMAIL", "BW_CLIENT_ID", "BW_CLIENT_SECRET", "BW_MASTER_PASSWORD", "VAULT_URL"]
    .filter((k) => !env[k]);
}
// A Worker cannot fetch another Worker on the same workers.dev account
// (returns 404); use the VAULT service binding when present.
async function rawVaultFetch(env, path, init = {}) {
  const base = env.VAULT_URL.replace(/\/$/, "");
  if (env.VAULT && typeof env.VAULT.fetch === "function") {
    // Service-binding requests carry no CF-Connecting-IP, and the vault
    // refuses token requests without a client IP (503). Identify this
    // internal caller with a fixed loopback address for rate limiting.
    const headers = new Headers(init.headers || {});
    if (!headers.has("X-Forwarded-For")) headers.set("X-Forwarded-For", "127.0.0.1");
    return env.VAULT.fetch(base + path, { ...init, headers });
  }
  return fetch(base + path, init);
}
async function vaultLogin(env) {
  if (session && session.expiresAt > Date.now() + 60_000) return session;
  const body = new URLSearchParams({
    grant_type: "client_credentials",
    scope: "api",
    client_id: env.BW_CLIENT_ID,
    client_secret: env.BW_CLIENT_SECRET,
    deviceType: "14",
    deviceIdentifier: "pinewell-vault-mcp",
    deviceName: "Pinewell Vault MCP",
  });
  const resp = await rawVaultFetch(env, "/identity/connect/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.access_token) {
    throw new Error(`Vault login failed (${resp.status}): ${data.error_description || data.error || "check BW_CLIENT_ID/BW_CLIENT_SECRET"}`);
  }
  if (Number(data.Kdf ?? 0) !== 0) {
    throw new Error("Vault account uses Argon2id KDF; this MCP currently supports PBKDF2 accounts only. Change KDF in vault settings or extend the MCP.");
  }
  const iterations = Number(data.KdfIterations || 600000);
  const email = env.BW_EMAIL.trim().toLowerCase();
  // Tolerate a stray leading/trailing space from dashboard entry.
  const candidates = [...new Set([env.BW_MASTER_PASSWORD, env.BW_MASTER_PASSWORD.trim()])];
  let userKeyBytes = null, lastErr = null;
  for (const candidate of candidates) {
    try {
      const masterKey = await pbkdf2(candidate, email, iterations, 32);
      const stretched = { enc: await hkdfExpand(masterKey, "enc", 32), mac: await hkdfExpand(masterKey, "mac", 32) };
      userKeyBytes = await decryptBytes(data.Key, stretched.enc, stretched.mac);
      break;
    } catch (e) { lastErr = e; }
  }
  if (!userKeyBytes) {
    throw new Error(`Could not unlock vault for ${email} (PBKDF2 ${iterations} iterations): ${lastErr?.message || "decrypt failed"}. BW_MASTER_PASSWORD must be the exact current vault master password.`);
  }
  if (userKeyBytes.length < 64) throw new Error("Invalid wrapped user key from vault");
  session = {
    accessToken: data.access_token,
    expiresAt: Date.now() + Number(data.expires_in || 3600) * 1000,
    userKeys: { enc: userKeyBytes.slice(0, 32), mac: userKeyBytes.slice(32, 64) },
    email: env.BW_EMAIL,
  };
  return session;
}
async function vaultFetch(env, path, init = {}) {
  const s = await vaultLogin(env);
  const resp = await rawVaultFetch(env, path, {
    ...init,
    headers: { Authorization: `Bearer ${s.accessToken}`, "Content-Type": "application/json", ...(init.headers || {}) },
  });
  if (resp.status === 401) { session = null; }
  const data = await resp.json().catch(() => null);
  if (!resp.ok) throw new Error(`Vault API ${init.method || "GET"} ${path} failed (${resp.status}): ${data?.error_description || data?.message || data?.Message || ""}`);
  return data;
}
async function cipherKeys(cipher, userKeys) {
  if (cipher.key && looksEncrypted(cipher.key)) {
    try {
      const raw = await decryptBytes(cipher.key, userKeys.enc, userKeys.mac);
      if (raw.length >= 64) return { enc: raw.slice(0, 32), mac: raw.slice(32, 64), key: cipher.key };
    } catch { /* fall through to user key */ }
  }
  return { ...userKeys, key: null };
}
async function syncVault(env) {
  const s = await vaultLogin(env);
  const data = await vaultFetch(env, "/api/sync?excludeDomains=true&excludeSends=true");
  return { session: s, ciphers: data.ciphers || [], folders: data.folders || [], profile: data.profile || {} };
}
async function decryptCipher(cipher, userKeys, { secrets = false } = {}) {
  const keys = await cipherKeys(cipher, userKeys);
  const out = {
    id: cipher.id,
    type: TYPE_NAMES[cipher.type] || cipher.type,
    name: await decryptStr(cipher.name, keys),
    folderId: cipher.folderId || null,
    favorite: !!cipher.favorite,
    revisionDate: cipher.revisionDate,
    deletedDate: cipher.deletedDate || null,
  };
  if (cipher.login) {
    out.username = await decryptStr(cipher.login.username, keys);
    out.uris = [];
    for (const u of cipher.login.uris || []) out.uris.push(await decryptStr(u.uri, keys));
    out.hasPassword = !!cipher.login.password;
    out.hasTotp = !!cipher.login.totp;
    if (secrets) {
      out.password = await decryptStr(cipher.login.password, keys);
      out.totpSecret = await decryptStr(cipher.login.totp, keys);
    }
  }
  if (secrets) {
    out.notes = await decryptStr(cipher.notes, keys);
    for (const section of ["card", "identity", "secureNote", "sshKey", "bankAccount", "driversLicense", "passport"]) {
      if (!cipher[section]) continue;
      out[section] = {};
      for (const [k, v] of Object.entries(cipher[section])) {
        out[section][k] = looksEncrypted(v) ? await decryptStr(v, keys) : v;
      }
    }
    if (Array.isArray(cipher.fields) && cipher.fields.length) {
      out.fields = [];
      for (const f of cipher.fields) {
        out.fields.push({
          name: await decryptStr(f.name, keys),
          value: f.type === 1 && !secrets ? null : await decryptStr(f.value, keys),
          type: f.type,
        });
      }
    }
  }
  return out;
}
async function findCipher(env, args) {
  const { session: s, ciphers } = await syncVault(env);
  const live = ciphers.filter((c) => !c.deletedDate);
  if (args.id) {
    const hit = live.find((c) => c.id === args.id);
    if (!hit) throw new Error(`No vault item with id ${args.id}`);
    return { session: s, cipher: hit };
  }
  const q = String(args.query || args.name || "").trim().toLowerCase();
  if (!q) throw new Error("Provide id or query");
  const matches = [];
  for (const c of live) {
    const d = await decryptCipher(c, s.userKeys);
    const hay = [d.name, d.username, ...(d.uris || [])].filter(Boolean).join(" ").toLowerCase();
    if (hay.includes(q)) matches.push({ cipher: c, decrypted: d });
  }
  if (!matches.length) throw new Error(`No vault item matches "${args.query}"`);
  if (matches.length > 1 && !args.first) {
    throw new Error(`Multiple items match "${args.query}": ${matches.map((m) => `${m.decrypted.name} (${m.cipher.id})`).join(", ")}. Pass id or first=true.`);
  }
  return { session: s, cipher: matches[0].cipher };
}

// ---------- TOTP ----------
function base32Decode(s) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = s.toUpperCase().replace(/[\s-]/g, "").replace(/=+$/, "");
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return new Uint8Array(out);
}
async function totpCode(secretRaw) {
  let secret = String(secretRaw || "").trim();
  let digits = 6, period = 30, algorithm = "SHA-1", steam = false;
  if (secret.startsWith("steam://")) { steam = true; secret = secret.slice(8); }
  else if (secret.toLowerCase().startsWith("otpauth://")) {
    const url = new URL(secret);
    secret = url.searchParams.get("secret") || "";
    digits = Number(url.searchParams.get("digits") || 6);
    period = Number(url.searchParams.get("period") || 30);
    const algo = (url.searchParams.get("algorithm") || "SHA1").toUpperCase().replace("-", "");
    algorithm = algo === "SHA256" ? "SHA-256" : algo === "SHA512" ? "SHA-512" : "SHA-1";
  }
  const counter = Math.floor(Date.now() / 1000 / period);
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setBigUint64(0, BigInt(counter));
  const digest = await hmac(base32Decode(secret), msg, algorithm);
  const offset = digest[digest.length - 1] & 0x0f;
  const codeInt = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3];
  if (steam) {
    const chars = "23456789BCDFGHJKMNPQRTVWXY";
    let code = "", n = codeInt;
    for (let i = 0; i < 5; i++) { code += chars[n % chars.length]; n = Math.floor(n / chars.length); }
    return { code, period, secondsRemaining: period - (Math.floor(Date.now() / 1000) % period) };
  }
  return {
    code: String(codeInt % 10 ** digits).padStart(digits, "0"),
    period,
    secondsRemaining: period - (Math.floor(Date.now() / 1000) % period),
  };
}

// ---------- tools ----------
async function buildLoginPayload(env, args, existing = null) {
  const s = await vaultLogin(env);
  const keys = existing ? await cipherKeys(existing, s.userKeys) : s.userKeys;
  const prev = existing ? await decryptCipher(existing, s.userKeys, { secrets: true }) : {};
  const pick = (k, fallback) => (args[k] !== undefined ? args[k] : fallback);
  const uris = pick("uris", prev.uris || (args.uri ? [args.uri] : []));
  const payload = {
    type: existing ? existing.type : (args.type === "secureNote" ? 2 : 1),
    name: await encryptStr(pick("name", prev.name), keys),
    notes: await encryptStr(pick("notes", prev.notes), keys),
    favorite: !!pick("favorite", prev.favorite),
    folderId: pick("folderId", prev.folderId) || null,
    reprompt: existing?.reprompt || 0,
    fields: existing?.fields || [],
    login: null,
    secureNote: null,
    card: existing?.card || null,
    identity: existing?.identity || null,
  };
  if (payload.type === 1) {
    payload.login = {
      username: await encryptStr(pick("username", prev.username), keys),
      password: await encryptStr(pick("password", prev.password), keys),
      totp: await encryptStr(pick("totp", prev.totpSecret), keys),
      uris: await Promise.all((uris || []).filter(Boolean).map(async (uri) => ({ uri: await encryptStr(uri, keys), match: null }))),
      fido2Credentials: existing?.login?.fido2Credentials || [],
    };
  } else if (payload.type === 2) {
    payload.secureNote = { type: 0 };
  }
  if (existing) {
    payload.id = existing.id;
    if (keys.key) payload.key = keys.key;
    payload.lastKnownRevisionDate = existing.revisionDate;
    // Preserve sections this MCP does not edit.
    for (const section of ["sshKey", "bankAccount", "driversLicense", "passport"]) {
      if (existing[section]) payload[section] = existing[section];
    }
    if (existing.passwordHistory) payload.passwordHistory = existing.passwordHistory;
  }
  return payload;
}

const TOOLS = [
  {
    name: "vault_status",
    description: "Check vault connection and counts (items, folders). No secrets returned.",
    inputSchema: { type: "object", properties: {} },
    run: async (env) => {
      const { ciphers, folders, profile } = await syncVault(env);
      return {
        vaultUrl: env.VAULT_URL, email: profile.email || env.BW_EMAIL,
        items: ciphers.filter((c) => !c.deletedDate).length,
        trashed: ciphers.filter((c) => c.deletedDate).length,
        folders: folders.length,
      };
    },
  },
  {
    name: "list_items",
    description: "List/search vault items. Returns name, username, URIs, type, folder — never passwords. Use get_password for a secret.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Substring match on name/username/URI" },
        type: { type: "string", enum: Object.values(TYPE_NAMES) },
        limit: { type: "number", default: 50 },
      },
    },
    run: async (env, args) => {
      const { session: s, ciphers } = await syncVault(env);
      const q = String(args.query || "").toLowerCase();
      const out = [];
      for (const c of ciphers.filter((x) => !x.deletedDate)) {
        const d = await decryptCipher(c, s.userKeys);
        if (args.type && d.type !== args.type) continue;
        if (q && ![d.name, d.username, ...(d.uris || [])].filter(Boolean).join(" ").toLowerCase().includes(q)) continue;
        out.push(d);
        if (out.length >= (args.limit || 50)) break;
      }
      return { count: out.length, items: out };
    },
  },
  {
    name: "get_item",
    description: "Get one item by id or unique query. Secrets (password, notes, card/identity fields) only when include_secrets=true.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string" }, query: { type: "string" }, first: { type: "boolean" },
        include_secrets: { type: "boolean", default: false },
      },
    },
    run: async (env, args) => {
      const { session: s, cipher } = await findCipher(env, args);
      return decryptCipher(cipher, s.userKeys, { secrets: !!args.include_secrets });
    },
  },
  {
    name: "get_password",
    description: "Reveal the password for one login item (by id or unique query). Explicit secret access — use only when the user asked to sign in or retrieve it.",
    inputSchema: { type: "object", properties: { id: { type: "string" }, query: { type: "string" }, first: { type: "boolean" } } },
    run: async (env, args) => {
      const { session: s, cipher } = await findCipher(env, args);
      const d = await decryptCipher(cipher, s.userKeys, { secrets: true });
      return { id: d.id, name: d.name, username: d.username, uris: d.uris, password: d.password };
    },
  },
  {
    name: "get_totp",
    description: "Generate the current TOTP code for one login item (by id or unique query).",
    inputSchema: { type: "object", properties: { id: { type: "string" }, query: { type: "string" }, first: { type: "boolean" } } },
    run: async (env, args) => {
      const { session: s, cipher } = await findCipher(env, args);
      const d = await decryptCipher(cipher, s.userKeys, { secrets: true });
      if (!d.totpSecret) throw new Error(`Item "${d.name}" has no TOTP secret`);
      return { id: d.id, name: d.name, ...(await totpCode(d.totpSecret)) };
    },
  },
  {
    name: "create_login",
    description: "Create a login item in the vault.",
    inputSchema: {
      type: "object", required: ["name"],
      properties: {
        name: { type: "string" }, username: { type: "string" }, password: { type: "string" },
        uri: { type: "string" }, uris: { type: "array", items: { type: "string" } },
        notes: { type: "string" }, totp: { type: "string" },
        folderId: { type: "string" }, favorite: { type: "boolean" },
      },
    },
    run: async (env, args) => {
      const payload = await buildLoginPayload(env, args);
      const created = await vaultFetch(env, "/api/ciphers", { method: "POST", body: JSON.stringify(payload) });
      return { id: created.id, name: args.name, created: true };
    },
  },
  {
    name: "create_secure_note",
    description: "Create a secure note item.",
    inputSchema: {
      type: "object", required: ["name"],
      properties: { name: { type: "string" }, notes: { type: "string" }, folderId: { type: "string" }, favorite: { type: "boolean" } },
    },
    run: async (env, args) => {
      const payload = await buildLoginPayload(env, { ...args, type: "secureNote" });
      const created = await vaultFetch(env, "/api/ciphers", { method: "POST", body: JSON.stringify(payload) });
      return { id: created.id, name: args.name, created: true };
    },
  },
  {
    name: "update_item",
    description: "Update fields of an existing item (login fields, name, notes, folder, favorite). Omitted fields keep current values.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string" }, query: { type: "string" }, first: { type: "boolean" },
        name: { type: "string" }, username: { type: "string" }, password: { type: "string" },
        uri: { type: "string" }, uris: { type: "array", items: { type: "string" } },
        notes: { type: "string" }, totp: { type: "string" },
        folderId: { type: "string" }, favorite: { type: "boolean" },
      },
    },
    run: async (env, args) => {
      const { cipher } = await findCipher(env, args);
      const payload = await buildLoginPayload(env, args, cipher);
      await vaultFetch(env, `/api/ciphers/${cipher.id}`, { method: "PUT", body: JSON.stringify(payload) });
      return { id: cipher.id, updated: true };
    },
  },
  {
    name: "delete_item",
    description: "Move an item to trash (soft delete, recoverable in the vault UI).",
    inputSchema: { type: "object", properties: { id: { type: "string" }, query: { type: "string" }, first: { type: "boolean" } } },
    run: async (env, args) => {
      const { cipher } = await findCipher(env, args);
      await vaultFetch(env, `/api/ciphers/${cipher.id}`, { method: "DELETE" });
      return { id: cipher.id, trashed: true };
    },
  },
  {
    name: "list_folders",
    description: "List vault folders (decrypted names).",
    inputSchema: { type: "object", properties: {} },
    run: async (env) => {
      const { session: s, folders } = await syncVault(env);
      const out = [];
      for (const f of folders) out.push({ id: f.id, name: await decryptStr(f.name, s.userKeys) });
      return { folders: out };
    },
  },
  {
    name: "create_folder",
    description: "Create a vault folder.",
    inputSchema: { type: "object", required: ["name"], properties: { name: { type: "string" } } },
    run: async (env, args) => {
      const s = await vaultLogin(env);
      const created = await vaultFetch(env, "/api/folders", {
        method: "POST", body: JSON.stringify({ name: await encryptStr(args.name, s.userKeys) }),
      });
      return { id: created.id, name: args.name, created: true };
    },
  },
  {
    name: "generate_password",
    description: "Generate a strong random password (does not save it).",
    inputSchema: {
      type: "object",
      properties: {
        length: { type: "number", default: 20 },
        symbols: { type: "boolean", default: true },
        digits: { type: "boolean", default: true },
      },
    },
    run: async (env, args) => {
      const length = Math.max(8, Math.min(128, args.length || 20));
      let pool = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
      if (args.digits !== false) pool += "0123456789";
      if (args.symbols !== false) pool += "!@#$%^&*()-_=+[]{}";
      const rand = crypto.getRandomValues(new Uint32Array(length));
      return { password: [...rand].map((n) => pool[n % pool.length]).join("") };
    },
  },
];

// ---------- MCP over Streamable HTTP ----------
function jsonRpc(id, result) { return { jsonrpc: "2.0", id, result }; }
function jsonRpcError(id, code, message) { return { jsonrpc: "2.0", id, error: { code, message } }; }

async function handleMcp(env, msg, authScope = "vault") {
  const { id, method, params } = msg || {};
  if (method === "initialize") {
    return jsonRpc(id, {
      protocolVersion: params?.protocolVersion || "2025-03-26",
      capabilities: { tools: {} },
      serverInfo: SERVER_INFO,
      instructions: "Pinewell Vault (NodeWarden/Bitwarden-compatible). list_items never returns passwords; use get_password/get_totp only when the user asked to sign in or retrieve a secret. Never echo retrieved passwords back to the user unless they explicitly asked to see them.",
    });
  }
  if (method === "ping") return jsonRpc(id, {});
  if (method === "tools/list") {
    return jsonRpc(id, { tools: TOOLS.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })) });
  }
  if (method === "tools/call") {
    const tool = TOOLS.find((t) => t.name === params?.name);
    if (!tool) return jsonRpcError(id, -32602, `Unknown tool: ${params?.name}`);
    if (WRITE_TOOLS.has(tool.name) && !scopeAllowsWrite(authScope)) {
      return jsonRpc(id, { content: [{ type: "text", text: `Error: scope "${authScope}" is read-only; ${tool.name} requires vault:write` }], isError: true });
    }
    const missing = missingConfig(env).filter((k) => k !== "MCP_AUTH_TOKEN");
    if (missing.length && tool.name !== "generate_password") {
      return jsonRpc(id, {
        content: [{ type: "text", text: `Vault MCP is not configured yet. Missing Worker secrets: ${missing.join(", ")}. See mcp/README.md in the pinewell-vault repo.` }],
        isError: true,
      });
    }
    try {
      const result = await tool.run(env, params.arguments || {});
      return jsonRpc(id, { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] });
    } catch (e) {
      return jsonRpc(id, { content: [{ type: "text", text: `Error: ${e.message}` }], isError: true });
    }
  }
  if (typeof method === "string" && method.startsWith("notifications/")) return null;
  return jsonRpcError(id ?? null, -32601, `Method not found: ${method}`);
}

// ---------- OAuth 2.0 Client Credentials ----------
// POST /oauth/token  grant_type=client_credentials&client_id=..&client_secret=..&scope=vault
// (form or JSON body, or HTTP Basic client auth). Returns a short-lived HS256
// access_token (JWT signed with MCP_AUTH_TOKEN) accepted everywhere the static
// bearer token is. Scopes: "vault" (full), "vault:read", "vault:write".
const OAUTH_SCOPES = ["vault", "vault:read", "vault:write"];
const WRITE_TOOLS = new Set(["create_login", "create_secure_note", "update_item", "delete_item", "create_folder"]);
const b64url = (bytes) => bytesToB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const b64urlDecode = (s) => b64ToBytes(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
async function signAccessToken(env, clientId, scope) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(enc.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const payload = b64url(enc.encode(JSON.stringify({
    iss: "pinewell-vault-mcp", sub: clientId, scope, iat: now, exp: now + 3600,
    jti: bytesToB64(crypto.getRandomValues(new Uint8Array(12))),
  })));
  const sig = await hmac(enc.encode(env.MCP_AUTH_TOKEN), enc.encode(`${header}.${payload}`));
  return { access_token: `${header}.${payload}.${b64url(sig)}`, token_type: "Bearer", expires_in: 3600, scope };
}
async function verifyAccessToken(env, token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) return null;
  const expected = await hmac(enc.encode(env.MCP_AUTH_TOKEN), enc.encode(`${parts[0]}.${parts[1]}`));
  if (!timingSafeEqual(b64url(expected), parts[2])) return null;
  try {
    const payload = JSON.parse(dec.decode(b64urlDecode(parts[1])));
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
}
async function handleTokenEndpoint(env, request) {
  if (!env.OAUTH_CLIENT_ID || !env.OAUTH_CLIENT_SECRET) {
    return Response.json({ error: "server_error", error_description: "OAuth client not configured (OAUTH_CLIENT_ID/OAUTH_CLIENT_SECRET secrets missing)" }, { status: 503 });
  }
  let params = {};
  const ct = request.headers.get("Content-Type") || "";
  if (ct.includes("application/json")) params = await request.json().catch(() => ({}));
  else params = Object.fromEntries(new URLSearchParams(await request.text().catch(() => "")));
  let clientId = params.client_id, clientSecret = params.client_secret;
  const basic = request.headers.get("Authorization") || "";
  if (basic.startsWith("Basic ")) {
    const decoded = dec.decode(b64ToBytes(basic.slice(6)));
    const i = decoded.indexOf(":");
    if (i > 0) { clientId = decoded.slice(0, i); clientSecret = decoded.slice(i + 1); }
  }
  if (params.grant_type !== "client_credentials") {
    return Response.json({ error: "unsupported_grant_type", error_description: "Only grant_type=client_credentials is supported" }, { status: 400 });
  }
  if (!timingSafeEqual(clientId || "", env.OAUTH_CLIENT_ID) || !timingSafeEqual(clientSecret || "", env.OAUTH_CLIENT_SECRET)) {
    return Response.json({ error: "invalid_client", error_description: "client_id or client_secret is incorrect" }, { status: 401 });
  }
  const scope = String(params.scope || "vault").trim();
  const requested = scope.split(/\s+/).filter(Boolean);
  if (!requested.every((s) => OAUTH_SCOPES.includes(s))) {
    return Response.json({ error: "invalid_scope", error_description: `Supported scopes: ${OAUTH_SCOPES.join(" ")}` }, { status: 400 });
  }
  return Response.json(await signAccessToken(env, clientId, requested.join(" ")));
}
// Returns { scope } for a valid static token or OAuth access token, else null.
async function authenticate(env, request) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!token) return null;
  if (timingSafeEqual(token, env.MCP_AUTH_TOKEN)) return { scope: "vault", via: "static-token" };
  const payload = await verifyAccessToken(env, token);
  if (payload) return { scope: payload.scope || "vault", via: "oauth", clientId: payload.sub };
  return null;
}
const scopeAllowsWrite = (scope) => scope.split(/\s+/).some((s) => s === "vault" || s === "vault:write");

// ---------- REST API (same auth + tools, plain JSON) ----------
async function runTool(env, name, args) {
  const tool = TOOLS.find((t) => t.name === name);
  const missing = missingConfig(env).filter((k) => k !== "MCP_AUTH_TOKEN");
  if (missing.length && name !== "generate_password") {
    const e = new Error(`Vault MCP is not configured yet. Missing Worker secrets: ${missing.join(", ")}`);
    e.status = 503;
    throw e;
  }
  return tool.run(env, args || {});
}
async function handleRest(env, request, url, authScope = "vault") {
  if (request.method !== "GET" && url.pathname !== "/api/generate-password" && !scopeAllowsWrite(authScope)) {
    return Response.json({ error: "insufficient_scope", error_description: `scope "${authScope}" is read-only; writes require vault:write` }, { status: 403 });
  }
  const parts = url.pathname.split("/").filter(Boolean); // ["api", ...]
  const method = request.method;
  const body = method === "GET" || method === "DELETE" ? {} : await request.json().catch(() => ({}));
  const q = Object.fromEntries(url.searchParams);
  const route = `${method} /${parts.join("/")}`;
  try {
    if (route === "GET /api/status") return Response.json(await runTool(env, "vault_status"));
    if (route === "GET /api/items") return Response.json(await runTool(env, "list_items", { query: q.query, type: q.type, limit: q.limit ? Number(q.limit) : undefined }));
    if (route === "POST /api/items") return Response.json(await runTool(env, "create_login", body), { status: 201 });
    if (route === "POST /api/notes") return Response.json(await runTool(env, "create_secure_note", body), { status: 201 });
    if (route === "GET /api/folders") return Response.json(await runTool(env, "list_folders"));
    if (route === "POST /api/folders") return Response.json(await runTool(env, "create_folder", body), { status: 201 });
    if (route === "POST /api/generate-password") return Response.json(await runTool(env, "generate_password", body));
    if (parts[1] === "items" && parts[2]) {
      const id = decodeURIComponent(parts[2]);
      if (method === "GET" && parts.length === 3) return Response.json(await runTool(env, "get_item", { id, include_secrets: q.secrets === "1" || q.secrets === "true" }));
      if (method === "GET" && parts[3] === "password") return Response.json(await runTool(env, "get_password", { id }));
      if (method === "GET" && parts[3] === "totp") return Response.json(await runTool(env, "get_totp", { id }));
      if ((method === "PATCH" || method === "PUT") && parts.length === 3) return Response.json(await runTool(env, "update_item", { ...body, id }));
      if (method === "DELETE" && parts.length === 3) return Response.json(await runTool(env, "delete_item", { id }));
    }
    return Response.json({ error: `No such route: ${route}`, routes: [
      "GET /api/status", "GET /api/items?query=&type=&limit=", "POST /api/items", "POST /api/notes",
      "GET /api/items/:id?secrets=1", "GET /api/items/:id/password", "GET /api/items/:id/totp",
      "PATCH /api/items/:id", "DELETE /api/items/:id",
      "GET /api/folders", "POST /api/folders", "POST /api/generate-password", "POST /mcp (MCP JSON-RPC)",
    ] }, { status: 404 });
  } catch (e) {
    return Response.json({ error: e.message }, { status: e.status || 400 });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
      const missing = missingConfig(env);
      return Response.json({
        service: SERVER_INFO.name, version: SERVER_INFO.version,
        mcpEndpoint: "/mcp", configured: missing.length === 0,
        missing: missing.length ? missing : undefined,
        vaultUrl: env.VAULT_URL || null,
      });
    }
    if (url.pathname === "/.well-known/oauth-authorization-server" || url.pathname === "/.well-known/oauth-protected-resource") {
      const origin = url.origin;
      return Response.json({
        issuer: origin,
        token_endpoint: `${origin}/oauth/token`,
        grant_types_supported: ["client_credentials"],
        token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic"],
        scopes_supported: OAUTH_SCOPES,
        resource: `${origin}/mcp`,
        bearer_methods_supported: ["header"],
      });
    }
    if (url.pathname === "/oauth/token" || url.pathname === "/oauth2/token") {
      if (request.method !== "POST") return Response.json({ error: "invalid_request", error_description: "POST grant_type=client_credentials" }, { status: 405 });
      if (!env.MCP_AUTH_TOKEN) return Response.json({ error: "server_error", error_description: "MCP_AUTH_TOKEN secret not set" }, { status: 503 });
      return handleTokenEndpoint(env, request);
    }
    if (url.pathname !== "/mcp" && !url.pathname.startsWith("/api/")) return new Response("Not found", { status: 404 });
    if (!env.MCP_AUTH_TOKEN) return Response.json({ error: "MCP_AUTH_TOKEN secret not set" }, { status: 503 });
    const authn = await authenticate(env, request);
    if (!authn) {
      return Response.json({ error: "Unauthorized", error_description: "Use the static bearer token, or get an access token from POST /oauth/token (grant_type=client_credentials)" }, { status: 401 });
    }
    if (url.pathname.startsWith("/api/")) return handleRest(env, request, url, authn.scope);
    if (request.method !== "POST") return new Response("Method not allowed (POST JSON-RPC to /mcp)", { status: 405 });
    let body;
    try { body = await request.json(); } catch { return Response.json(jsonRpcError(null, -32700, "Parse error"), { status: 400 }); }
    if (Array.isArray(body)) {
      const responses = [];
      for (const msg of body) {
        const r = await handleMcp(env, msg, authn.scope);
        if (r) responses.push(r);
      }
      return responses.length ? Response.json(responses) : new Response(null, { status: 202 });
    }
    const response = await handleMcp(env, body, authn.scope);
    return response ? Response.json(response) : new Response(null, { status: 202 });
  },
};
