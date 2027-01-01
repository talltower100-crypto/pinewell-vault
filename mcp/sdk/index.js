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
  constructor({ url = "https://pinewell-vault-mcp.talltower100.workers.dev", token } = {}) {
    if (!token) throw new Error("PinewellVault: token is required (MCP_AUTH_TOKEN)");
    this.url = url.replace(/\/$/, "");
    this.token = token;
    this._id = 0;
  }

  /** Raw MCP tool call. Returns the tool's parsed JSON result. */
  async call(tool, args = {}) {
    const resp = await fetch(`${this.url}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${this.token}`, "Content-Type": "application/json" },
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
      headers: { Authorization: `Bearer ${this.token}`, "Content-Type": "application/json" },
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
