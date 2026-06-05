# pbin

Self-hosted pastebin. Text and files. Multi-user. Go + SQLite, single binary.

## Overview

pbin stores everything on disk — text pastes become `.txt` files, binary input becomes `.bin` files, other uploads keep their original extension. Files are bucketed by owner then by the first two characters of the paste ID (`uploads/alice/ab/abXXXXXX.ext`), keeping any single directory manageable at scale. The SQLite database holds only metadata.

Pastes are private by default. Visibility is per-paste and can be toggled by the owner or an admin. Pastes can also be shared with specific users (read access without making them public).

Content is rendered inline when possible. Text and code files display in `<pre>`. Binary files are shown as an xxd-style hex dump (capped at 64 KB) alongside a download button. Everything else gets a download button.

## Architecture

```
cmd/pbin/          entry point, wires dependencies, seeds config tokens
internal/
  config/          YAML config loader, User struct
  auth/            HMAC-signed session cookies, bearer token extraction
  db/              SQLite connection, schema migration (runs on every start)
  store/           Paste CRUD (store.go), token management (tokens.go)
  server/          HTTP handlers, templates (embedded via embed.FS)
```

**No framework.** Routes are registered directly on `http.ServeMux` (Go 1.22 pattern syntax). Templates are `html/template` embedded in the binary at compile time.

**Auth model:**
- Browser sessions: HMAC-signed cookie, 7-day TTL
- API access: bearer tokens stored in the `tokens` table (`kind = api`)
- Inbox uploads: bearer tokens with `kind = inbox` (write-only, no read access)
- All token auth goes through the DB; config-file tokens are seeded at startup via `INSERT OR IGNORE`

## Setup

### Docker

```sh
cp config.yaml.example config.yaml
# edit config.yaml — set secret_key, add users, set password hashes
./pbin hash-password "yourpassword"   # or: go run ./cmd/pbin hash-password "..."

docker compose up -d
```

### From source

```sh
go mod tidy
go run ./cmd/pbin config.yaml
```

## Configuration

`config.yaml`:

```yaml
listen_addr: ":8080"
base_url: "https://paste.example.com"   # used in API responses
database_path: "/data/pbin.db"
uploads_dir: "/data/uploads"
max_file_size: 26214400                 # bytes, default 25 MB
secret_key: "..."                       # min 32 chars, keep secret

users:
  - username: alice
    password_hash: "$2a$10$..."         # bcrypt, generate with: pbin hash-password
    admin: true
    token: "seed-api-token"             # optional, seeded into DB at startup
    inbox_token: "seed-inbox-token"     # optional, seeded into DB at startup

  - username: bob
    password_hash: "$2a$10$..."
    admin: false
```

Config-file `token` and `inbox_token` fields are convenience seeds. Tokens are managed at runtime via `/admin/tokens` and stored in the DB. Removing a token from the config does not revoke it — use the UI or revoke via the API.

| Field | Default | Notes |
|---|---|---|
| `listen_addr` | `:8080` | |
| `database_path` | `/data/pbin.db` | |
| `uploads_dir` | `/data/uploads` | created on startup |
| `max_file_size` | 26214400 | 25 MB |
| `base_url` | derived from request | set for correct URLs behind a proxy |
| `secret_key` | — | required |

## API

All write endpoints require `Authorization: Bearer <token>` with an `api`-kind token.

### POST /api/paste

Create a paste. Accepts `multipart/form-data`.

| Field | Type | Notes |
|---|---|---|
| `body` | string | Text content |
| `file` | file | File upload (takes priority over `body`) |
| `title` | string | Optional |
| `public` | bool | Default: `false` |
| `ttl_days` | int | Optional expiry |

Response:
```json
{"id": "abc12345", "url": "https://example.com/p/abc12345"}
```

### DELETE /api/paste/:id

Delete a paste. Owners can delete their own; admins can delete any.

### GET /api/paste/:id/share

List users with read access to a paste. Owner or admin only.

### POST /api/paste/:id/share

Grant read access to a user. Body: `username=bob`.

### DELETE /api/paste/:id/share/:username

Revoke read access.

### POST /inbox/:token

Same fields as `POST /api/paste` except `public` (always private). Authenticated by `inbox`-kind token only. No `Authorization` header needed — the token is in the URL.

---

### CLI

```sh
# Install
cp pbin /usr/local/bin/pbin
mkdir -p ~/.config/pbin
cat > ~/.config/pbin/rc <<EOF
PBIN_URL=https://paste.example.com
PBIN_TOKEN=your-api-token
EOF

# Usage
echo "hello" | pbin                    # paste stdin
pbin file.txt                          # paste file
pbin -t "title" -p file.txt            # titled, public
pbin -x 7 file.txt                     # expires in 7 days
git diff | pbin -t "current diff"
pbin -d abc12345                       # delete
```

---

## Viewing pastes

| URL | Notes |
|---|---|
| `/p/:id` | Rendered view. Private pastes require session or API token. |
| `/p/:id/raw` | Raw file inline (`Content-Disposition: inline`). |
| `/p/:id/download` | Forced download (`Content-Disposition: attachment`). |

Logged-in owners see visibility badges and can toggle public/private directly from the paste view.

---

## Admin UI

`/admin` — requires session login.

- Paste list with visibility toggle, share management, delete
- Shared pastes from other users appear in the list (read-only controls)
- Upload form with drag & drop and clipboard paste (`^V`)
- Inbox URLs shown for any `inbox`-kind tokens

`/admin/tokens` — create and revoke tokens.

- `api` tokens: full read/write API access
- `inbox` tokens: write-only, for sharing with external senders via `/inbox/:token`
- Optional label and expiry date per token
- Click a token value to copy to clipboard

---

## Reverse proxy

```nginx
server {
    listen 443 ssl;
    server_name paste.example.com;
    client_max_body_size 50M;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

---

## Database schema

```sql
pastes       -- id, owner, title, body (legacy), filename, content_type,
             --   file_path, file_size, public, expires_at, created_at
paste_shares -- paste_id → pastes(id), username
tokens       -- id, owner, token, kind (api|inbox), label, expires_at, created_at
```

Migration runs automatically on startup via `CREATE TABLE IF NOT EXISTS`. No separate migration tool.
