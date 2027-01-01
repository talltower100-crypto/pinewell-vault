// Pinewell Vault SDK — zero-dependency client for the pinewell-vault-mcp
// Worker (MCP + REST). Works in Node 18+, browsers, and Workers.
//
//   import { PinewellVault } from "./sdk/index.js";
//   const vault = new PinewellVault({ token: process.env.PINEWELL_VAULT_MCP_TOKEN });
//   const { items } = await vault.listItems({ query: "github" });
//   const { password } = await vault.getPassword({ query: "github" });
//
// listItems never returns passwords; getPassword/getItem({includeSecrets})
// are the explicit secret-revealing calls.

export class PinewellVault {
  // Auth: either { token } (static MCP_AUTH_TOKEN) or OAuth 2.0 client
  // credentials { clientId, clientSecret, scope = "vault" } — the SDK fetches
  // and caches an access token from POST /oauth/token automatically.
  constructor({ url = "https://pinewell-vault-mcp.talltower100.workers.dev", token, clientId, clientSecret, scope = "vault" } = {}) {
    if (!token && !(clientId && clientSecret)) {
      throw new Error("PinewellVault: pass token, or clientId + clientSecret (OAuth client credentials)");
    }
    this.url = url.replace(/\/$/, "");
    this.token = token || null;
    this.clientId = clientId;
    this.clientSecret = clientSecret;
    this.scope = scope;
    this._accessToken = null;
    this._accessTokenExpiresAt = 0;
    this._id = 0;
  }

  async _bearer() {
    if (this.token) return this.token;
    if (this._accessToken && this._accessTokenExpiresAt > Date.now() + 30_000) return this._accessToken;
    const resp = await fetch(`${this.url}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: this.clientId,
        client_secret: this.clientSecret,
        scope: this.scope,
      }),
    });
    const data = await resp.json().catch(() => null);
    if (!resp.ok || !data?.access_token) {
      throw new Error(`OAuth token request failed (${resp.status}): ${data?.error_description || data?.error || ""}`);
    }
    this._accessToken = data.access_token;
    this._accessTokenExpiresAt = Date.now() + Number(data.expires_in || 3600) * 1000;
    return this._accessToken;
  }

  /** Raw MCP tool call. Returns the tool's parsed JSON result. */
  async call(tool, args = {}) {
    const resp = await fetch(`${this.url}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${await this._bearer()}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++this._id, method: "tools/call", params: { name: tool, arguments: args } }),
    });
    const data = await resp.json().catch(() => null);
    if (!resp.ok) throw new Error(`Vault MCP HTTP ${resp.status}: ${data?.error || ""}`);
    if (data?.error) throw new Error(`Vault MCP error: ${data.error.message}`);
    const text = data?.result?.content?.[0]?.text ?? "";
    if (data?.result?.isError) throw new Error(text.replace(/^Error: /, ""));
    return JSON.parse(text);
  }

  /** Raw REST call, e.g. vault.api("GET", "/api/items?query=github"). */
  async api(method, path, body) {
    const resp = await fetch(this.url + path, {
      method,
      headers: { Authorization: `Bearer ${await this._bearer()}`, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await resp.json().catch(() => null);
    if (!resp.ok) throw new Error(`Vault API HTTP ${resp.status}: ${data?.error || ""}`);
    return data;
  }

  status() { return this.call("vault_status"); }
  listItems({ query, type, limit } = {}) { return this.call("list_items", { query, type, limit }); }
  getItem({ id, query, first, includeSecrets = false } = {}) {
    return this.call("get_item", { id, query, first, include_secrets: includeSecrets });
  }
  getPassword({ id, query, first } = {}) { return this.call("get_password", { id, query, first }); }
  getTotp({ id, query, first } = {}) { return this.call("get_totp", { id, query, first }); }
  createLogin({ name, username, password, uri, uris, notes, totp, folderId, favorite } = {}) {
    return this.call("create_login", { name, username, password, uri, uris, notes, totp, folderId, favorite });
  }
  createSecureNote({ name, notes, folderId, favorite } = {}) {
    return this.call("create_secure_note", { name, notes, folderId, favorite });
  }
  updateItem({ id, query, first, ...fields } = {}) { return this.call("update_item", { id, query, first, ...fields }); }
  deleteItem({ id, query, first } = {}) { return this.call("delete_item", { id, query, first }); }
  listFolders() { return this.call("list_folders"); }
  createFolder(name) { return this.call("create_folder", { name }); }
  generatePassword({ length, symbols, digits } = {}) { return this.call("generate_password", { length, symbols, digits }); }
}

export default PinewellVault;
