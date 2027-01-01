# Pinewell Vault MCP

MCP server (Streamable HTTP, JSON-RPC over `POST /mcp`) that lets Muse and
other MCP clients work with the Pinewell Vault (NodeWarden,
Bitwarden-compatible) at https://pinewell-vault.talltower100.workers.dev.

Deployed as its own Cloudflare Worker: **pinewell-vault-mcp**
(`https://pinewell-vault-mcp.talltower100.workers.dev/mcp`).

## Tools

| Tool | What it does |
| --- | --- |
| `vault_status` | Connection check, item/folder counts |
| `list_items` | List/search items — name, username, URIs only, **never passwords** |
| `get_item` | One item; secrets only with `include_secrets=true` |
| `get_password` | Reveal one login's password (explicit secret access) |
| `get_totp` | Current TOTP code for one login |
| `create_login` / `create_secure_note` | Add items |
| `update_item` | Edit fields, omitted fields keep current values |
| `delete_item` | Move to trash (soft delete) |
| `list_folders` / `create_folder` | Folders |
| `generate_password` | Random password, not saved |

## Security model — read this

Bitwarden/NodeWarden is end-to-end encrypted: the vault server only stores
ciphertext. For an MCP client to read or write plaintext items, *something*
must hold the decryption material. Here that is this Worker: it logs in with
the account API key and derives the master key from `BW_MASTER_PASSWORD`
(PBKDF2 accounts; Argon2id accounts are not supported yet), unwraps the user
key, and decrypts ciphers in memory per request. The master password is never
sent to the vault server.

That means:

- Whoever holds `MCP_AUTH_TOKEN` can read the whole vault through the tools.
  Treat it like a master password. Rotate it if it leaks
  (`wrangler secret put MCP_AUTH_TOKEN`).
- Worker secrets are encrypted at rest by Cloudflare and are not in this repo.
- `list_items`/`search` never return passwords, so routine browsing doesn't
  pull secrets into an agent's context. `get_password` is a separate,
  explicit tool.
- Revoke access any time: rotate the vault API key (vault Settings → API key),
  change the master password, or delete the `pinewell-vault-mcp` Worker.

## Setup (one time)

1. Register your vault account at the vault URL (first account), then in the
   vault web UI open **Settings → API key** (account API keys / CLI keys) and
   note `client_id` (`user.<uuid>`) and `client_secret`.
2. Set the Worker secrets (dashboard: Workers & Pages → `pinewell-vault-mcp`
   → Settings → Variables and Secrets → add as **Secret**, or CLI):

   ```sh
   cd mcp
   npx wrangler secret put MCP_AUTH_TOKEN
   npx wrangler secret put BW_EMAIL
   npx wrangler secret put BW_CLIENT_ID
   npx wrangler secret put BW_CLIENT_SECRET
   npx wrangler secret put BW_MASTER_PASSWORD
   ```

   `MCP_AUTH_TOKEN` is a long random string you choose — it's the key MCP
   clients present.
3. Verify: `curl https://pinewell-vault-mcp.talltower100.workers.dev/health`
   should show `"configured": true`, then call `vault_status` over MCP.

## Connect from Muse

Muse connects through a custom connector: provider `pinewell-vault-mcp`,
API key = your `MCP_AUTH_TOKEN`, host
`pinewell-vault-mcp.talltower100.workers.dev`, bearer header. The connector
doc + helper live in `~/workspace/custom-connectors/custom.pinewell-vault-mcp/`
on the Muse VM; Muse then calls tools via that helper.

## Connect from other MCP clients

Any Streamable HTTP MCP client: URL
`https://pinewell-vault-mcp.talltower100.workers.dev/mcp`, header
`Authorization: Bearer <MCP_AUTH_TOKEN>`.

## Deploy

```sh
cd mcp && npx wrangler deploy
```

The vault Worker itself (`pinewell-vault`) deploys separately from the repo
root via Workers Builds on push to `main`; this MCP Worker is deployed
manually so vault updates never touch it.
