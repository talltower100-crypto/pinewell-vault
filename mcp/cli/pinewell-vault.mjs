#!/usr/bin/env node
// pinewell-vault CLI — talks to the pinewell-vault-mcp Worker (MCP/REST).
//
//   export PINEWELL_VAULT_MCP_TOKEN=<MCP_AUTH_TOKEN>
//   pinewell-vault status
//   pinewell-vault list [query]
//   pinewell-vault get <id|query> [--secrets]
//   pinewell-vault password <id|query>
//   pinewell-vault totp <id|query>
//   pinewell-vault add-login --name GitHub --username aidan --password ... --uri https://github.com
//   pinewell-vault add-note --name "Recovery codes" --notes "..."
//   pinewell-vault update <id|query> --password ...
//   pinewell-vault delete <id|query>
//   pinewell-vault folders | add-folder <name>
//   pinewell-vault generate [--length 24] [--no-symbols]
//
// Optional: PINEWELL_VAULT_MCP_URL (default https://pinewell-vault-mcp.talltower100.workers.dev)

import { PinewellVault } from "../sdk/index.js";

const token = process.env.PINEWELL_VAULT_MCP_TOKEN;
const clientId = process.env.PINEWELL_VAULT_CLIENT_ID;
const clientSecret = process.env.PINEWELL_VAULT_CLIENT_SECRET;
if (!token && !(clientId && clientSecret)) {
  console.error("Set PINEWELL_VAULT_MCP_TOKEN, or PINEWELL_VAULT_CLIENT_ID + PINEWELL_VAULT_CLIENT_SECRET (OAuth client credentials).");
  process.exit(2);
}
const vault = new PinewellVault({
  url: process.env.PINEWELL_VAULT_MCP_URL, token, clientId, clientSecret,
  scope: process.env.PINEWELL_VAULT_SCOPE || "vault",
});

const [cmd, ...rest] = process.argv.slice(2);
const flags = {};
const positional = [];
for (let i = 0; i < rest.length; i++) {
  const a = rest[i];
  if (a.startsWith("--")) {
    const key = a.slice(2);
    if (key.startsWith("no-")) flags[key.slice(3)] = false;
    else if (rest[i + 1] !== undefined && !rest[i + 1].startsWith("--")) flags[key] = rest[++i];
    else flags[key] = true;
  } else positional.push(a);
}
const target = () => {
  const t = positional.join(" ");
  if (!t) throw new Error("Provide an item id or search query");
  return /^[0-9a-f-]{36}$/i.test(t) ? { id: t } : { query: t, first: !!flags.first };
};
const print = (v) => console.log(typeof v === "string" ? v : JSON.stringify(v, null, 2));

try {
  switch (cmd) {
    case "status": print(await vault.status()); break;
    case "list": print(await vault.listItems({ query: positional.join(" ") || undefined, type: flags.type, limit: flags.limit ? Number(flags.limit) : undefined })); break;
    case "get": print(await vault.getItem({ ...target(), includeSecrets: !!flags.secrets })); break;
    case "password": print((await vault.getPassword(target())).password); break;
    case "totp": { const r = await vault.getTotp(target()); print(`${r.code} (${r.secondsRemaining}s left)`); break; }
    case "add-login":
      print(await vault.createLogin({
        name: flags.name, username: flags.username, password: flags.password,
        uri: flags.uri, notes: flags.notes, totp: flags.totp,
        folderId: flags.folder, favorite: !!flags.favorite,
      })); break;
    case "add-note":
      print(await vault.createSecureNote({ name: flags.name, notes: flags.notes, folderId: flags.folder, favorite: !!flags.favorite })); break;
    case "update": {
      const { name, username, password, uri, notes, totp, folder, favorite } = flags;
      print(await vault.updateItem({ ...target(), name, username, password, uri, notes, totp, folderId: folder, favorite: favorite === undefined ? undefined : !!favorite }));
      break;
    }
    case "delete": print(await vault.deleteItem(target())); break;
    case "folders": print(await vault.listFolders()); break;
    case "add-folder": print(await vault.createFolder(positional.join(" "))); break;
    case "generate":
      print((await vault.generatePassword({
        length: flags.length ? Number(flags.length) : undefined,
        symbols: flags.symbols, digits: flags.digits,
      })).password); break;
    default:
      console.error("Commands: status | list [query] | get <id|query> [--secrets] | password <id|query> | totp <id|query> | add-login --name .. [--username .. --password .. --uri .. --notes .. --totp ..] | add-note --name .. --notes .. | update <id|query> [--password ..] | delete <id|query> | folders | add-folder <name> | generate [--length N]");
      process.exit(2);
  }
} catch (e) {
  console.error("Error:", e.message);
  process.exit(1);
}
