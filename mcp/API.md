# Pinewell Vault API

Base URL: `https://pinewell-vault-mcp.talltower100.workers.dev`

## Auth — OAuth 2.0 Client Credentials (or static token)

```sh
curl -X POST https://pinewell-vault-mcp.talltower100.workers.dev/oauth/token \
  -d grant_type=client_credentials \
  -d client_id=<OAUTH_CLIENT_ID> \
  -d client_secret=<OAUTH_CLIENT_SECRET> \
  -d scope=vault
# → { "access_token": "<JWT>", "token_type": "Bearer", "expires_in": 3600, "scope": "vault" }
```

- `grant_type` must be `client_credentials` (the only supported grant).
- Client auth via form/JSON body (`client_secret_post`) or HTTP Basic (`client_secret_basic`).
- Scopes: `vault` (full), `vault:read` (read-only — writes return 403), `vault:write`.
- Discovery: `GET /.well-known/oauth-authorization-server`.
- Then call `/api/*` or `/mcp` with `Authorization: Bearer <access_token>`.
  The static `MCP_AUTH_TOKEN` also works as a bearer token (full `vault` scope).

This is the plaintext API layer over the vault: the Worker decrypts ciphers
server-side (see README.md security model). The underlying vault server API
(Bitwarden-compatible, ciphertext only) remains at
`https://pinewell-vault.talltower100.workers.dev` (`/identity/connect/token`,
`/api/sync`, `/api/ciphers`, …) for Bitwarden clients.

## REST

| Method & path | Body / params | Returns |
| --- | --- | --- |
| `GET /health` | — (no auth) | service, configured?, missing secrets |
| `GET /api/status` | — | vault URL, email, item/folder counts |
| `GET /api/items?query=&type=&limit=` | substring search; type = login/secureNote/card/identity/… | items **without passwords** |
| `POST /api/items` | `{name, username, password, uri\|uris, notes, totp, folderId, favorite}` | `{id, created}` |
| `POST /api/notes` | `{name, notes, folderId, favorite}` | `{id, created}` |
| `GET /api/items/:id?secrets=1` | secrets=1 includes password/notes/card fields | one item |
| `GET /api/items/:id/password` | — | `{id, name, username, uris, password}` |
| `GET /api/items/:id/totp` | — | `{code, period, secondsRemaining}` |
| `PATCH /api/items/:id` | any of name/username/password/uri(s)/notes/totp/folderId/favorite | `{id, updated}` |
| `DELETE /api/items/:id` | — | `{id, trashed}` (soft delete) |
| `GET /api/folders` | — | folders with decrypted names |
| `POST /api/folders` | `{name}` | `{id, created}` |
| `POST /api/generate-password` | `{length, symbols, digits}` | `{password}` |

Errors: JSON `{error}` with 400/401/404/503 (503 = vault secrets not set yet).

```sh
curl -H "Authorization: Bearer $PINEWELL_VAULT_MCP_TOKEN" \
  "https://pinewell-vault-mcp.talltower100.workers.dev/api/items?query=github"
```

## MCP

`POST /mcp` — MCP Streamable HTTP JSON-RPC. Tools: `vault_status`,
`list_items`, `get_item`, `get_password`, `get_totp`, `create_login`,
`create_secure_note`, `update_item`, `delete_item`, `list_folders`,
`create_folder`, `generate_password`. See README.md.

## SDK

`mcp/sdk/index.js` — zero-dependency `PinewellVault` class (Node 18+,
browser, Workers) wrapping both MCP (`call`) and REST (`api`), with named
methods per tool.

## CLI

`mcp/cli/pinewell-vault.mjs` — `status`, `list`, `get`, `password`, `totp`,
`add-login`, `add-note`, `update`, `delete`, `folders`, `add-folder`,
`generate`. Token from `PINEWELL_VAULT_MCP_TOKEN`.
