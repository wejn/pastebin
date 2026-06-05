# pbin

Self-hosted pastebin. Text and files. Multi-user. Go + SQLite, single binary.

## Overview

pbin stores everything on disk — text pastes become `.txt` files, binary input becomes `.bin` files, other uploads keep their original extension. Files are bucketed by owner then by the first two characters of the paste ID (`uploads/{username}/ab/abXXXXXX.ext`), keeping any single directory manageable at scale. The SQLite database holds only metadata.

Pastes are private by default. Visibility is per-paste and can be toggled by the owner or an admin. Pastes can also be shared with specific users (read access without making them public).

Content is rendered inline when possible. Text and code files display in `<pre>`. Binary files show as an xxd-style hex dump (capped at 64 KB) with a download button. Expired pastes are visually dimmed in the admin list and purged automatically by a background reaper (hourly).

## Architecture

```
cmd/pbin/          entry point, wires dependencies, seeds config tokens, starts reaper
internal/
  config/          YAML config loader, User struct
  auth/            HMAC-signed session cookies, bearer token extraction
  db/              SQLite connection, schema migration (runs on every start)
  store/           Paste CRUD (store.go), token management (tokens.go)
  server/          HTTP handlers, templates (embedded via embed.FS)
                   static/ — embedded static assets (fflate.min.js)
```

**No framework.** Routes are registered directly on `http.ServeMux` (Go 1.22 pattern syntax). Templates are `html/template` embedded in the binary at compile time.

**Auth model:**
- Browser sessions: HMAC-signed cookie, 7-day TTL
- API access: bearer tokens stored in the `tokens` table (`kind = api`)
- Inbox uploads: bearer tokens with `kind = inbox` (write-only, no read access)
- All token auth goes through the DB; config-file tokens are seeded at startup via `INSERT OR IGNORE` and can be managed (revoked, extended) from the UI

## Setup

### Docker

```sh
cp config.yaml.example config.yaml
# edit config.yaml — set secret_key, add users, set password hashes
go run ./cmd/pbin hash-password "yourpassword"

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

Config-file `token` and `inbox_token` are convenience seeds — inserted into the `tokens` table at startup (`INSERT OR IGNORE`) with label `"config"`. Removing them from the config does not revoke them; use `/admin/tokens` for that.

| Field | Default | Notes |
|---|---|---|
| `listen_addr` | `:8080` | |
| `database_path` | `/data/pbin.db` | |
| `uploads_dir` | `/data/uploads` | created on startup |
| `max_file_size` | 26214400 | 25 MB |
| `base_url` | derived from request | set when behind a reverse proxy |
| `secret_key` | — | required |

## API

All write endpoints require `Authorization: Bearer <token>` with an `api`-kind token, or a valid session cookie (browser-based uploads).

### POST /api/paste

Create a paste. Accepts `multipart/form-data`.

| Field | Type | Notes |
|---|---|---|
| `body` | string | Text content |
| `file` | file | File upload (takes priority over `body`) |
| `title` | string | Optional |
| `public` | bool | Default: `false` |
| `ttl_days` | int | Optional expiry in days |

Response: `{"id": "abc12345", "url": "https://example.com/p/abc12345"}`

### DELETE /api/paste/:id

Delete a paste. Owners can delete their own; admins can delete any.

### GET /api/paste/:id/share

List users with read access to a paste. Owner or admin only.

### POST /api/paste/:id/share

Grant read access to a user. Body: `username=bob`.

### DELETE /api/paste/:id/share/:username

Revoke read access.

### GET /inbox/:token

Renders a public upload form for the inbox token's owner. No auth required — anyone with the URL can use it.

### POST /inbox/:token

Same fields as `POST /api/paste` except `public` (always private). Token is in the URL, no `Authorization` header needed.

---

### CLI

`pbin-cli` is a Python 3 script with no third-party dependencies (stdlib only). Content-type is detected automatically: named files use extension lookup, stdin is sniffed from the first 512 bytes.

```sh
# Install
cp pbin-cli /usr/local/bin/pbin
chmod +x /usr/local/bin/pbin

# Configure
mkdir -p ~/.config/pbin
cat > ~/.config/pbin/rc <<'EOF'
PBIN_URL=https://paste.example.com
PBIN_TOKEN=your-api-token
PBIN_INBOX_TOKEN=your-inbox-token   # optional
EOF
# or use env vars: PBIN_URL, PBIN_TOKEN, PBIN_INBOX_TOKEN, PBIN_RC (custom rc path)

# Upload
echo "hello" | pbin                    # paste stdin
pbin file.txt                          # paste a file
pbin -t "title" -p file.txt            # titled, public
pbin -x 7 file.txt                     # expires in 7 days
pbin --id-only file.txt                # print only the paste ID
git diff | pbin -t "current diff"

# Delete
pbin -d abc12345

# Sharing
pbin share abc12345                    # list who has access
pbin share abc12345 -a bob             # grant bob access
pbin share abc12345 -r bob             # revoke bob's access
```

If only `PBIN_INBOX_TOKEN` is set (no `PBIN_TOKEN`), the CLI operates in inbox-only mode: uploads work as normal but are always private, and delete/share/`--public` are unavailable. Useful for machines that should only be able to drop files, not manage them.

---

## Viewing pastes

| URL | Notes |
|---|---|
| `/p/:id` | Rendered view. Private pastes require session or API token. |
| `/p/:id/raw` | Inline when possible, download for binary. See security section. |
| `/p/:id/download` | Forced download (`Content-Disposition: attachment`). |
| `/p/:id/qr` | QR code PNG (256px) encoding the paste URL. `?for=view\|raw\|download` selects target. Same access rules as viewing. |

Logged-in owners see visibility and sharing badges on the paste view, and can toggle public/private inline without returning to the admin index. A QR button opens a modal with tabs for view / raw / download.

---

## Security

All `/p/:id/raw` responses include:

- `Content-Security-Policy: sandbox; default-src 'none'; img-src data:` — document is isolated from the main origin; scripts cannot execute; no outbound network requests (prevents IP leakage via remote images); inline data-URI images are allowed
- `X-Content-Type-Options: nosniff` — browser cannot promote content type via sniffing

Disposition and content-type normalisation on `/raw`:
- `text/*`, `image/*`, PDF, JSON, XML → served with original type, `inline`
- Other text-like types (`application/x-ruby`, `application/x-sh`, etc.) → served as `text/plain`, `inline`
- Everything else → `attachment` (forced download)

The CSP sandbox means even `text/html` and `image/svg+xml` pastes render inertly — no scripts execute and no resources load from external origins.

---

## Admin UI

`/admin` — requires session login.

- Paste list with visibility toggle, share management, delete, expiry extension
- Expired pastes are visually dimmed with a red `expired` badge
- Each manageable row has a days input (default 7) and `+` button to extend expiry; extension adds to the existing expiry if it's still in the future, otherwise from now
- Shared pastes from other users appear in the list (controls hidden for non-owners)
- Collapsible upload form with drag & drop and clipboard paste (`^V`)
- Inbox URLs shown blurred (reveal on hover)
- Responsive: table layout on desktop, card layout on mobile with three-dot menu for less-common actions

**Pagination:** The paste list uses paginated navigation: **← prev · Page [N ▼] / total · next →**. The page dropdown allows direct jump to any page. Click **load all** 

**Bulk operations (desktop):** click "load all" to load up to 500 pastes (capped with a warning if exceeded). Select rows with checkboxes, then use the sticky toolbar to:
- Delete selected
- Make public / make private
- Share with / unshare from a user (dropdown of available users)
- Download as zip (assembled client-side, no compression)

The toolbar shows live progress (`x/y`) and stays visible while scrolling.

`/admin/tokens` — create and revoke tokens.

- `api` tokens: full read/write API access
- `inbox` tokens: write-only, for `/inbox/:token`
- Optional label and expiry date per token
- Click a token value to copy to clipboard
- Admins see all users' tokens

`/admin/paste/:id/share` — manage per-paste read access grants.

`/admin/paste/:id/extend` (`POST`) — extend expiry. Body: `days=N`.

---

## Background reaper

A goroutine ticks every hour and calls `store.PurgeExpired()`, which:
1. Collects file paths for all expired pastes
2. Deletes the DB rows
3. Removes files from disk

Logged at info level when anything is purged.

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

## Tests

End-to-end tests live in `tests/` and run against a real server with a temp SQLite DB:

```sh
go test ./tests/... -v
```

The suite covers: auth, paste creation and access control, raw/download/QR endpoints, inbox, sharing, delete, token management, user management, admin index, expiry, the background reaper, content-type detection, and security header invariants. ~55 tests, no mocks.

---

## Database schema

```sql
pastes       -- id, owner, title, body (legacy), filename, content_type,
             --   file_path, file_size, public, expires_at, created_at
paste_shares -- paste_id → pastes(id) ON DELETE CASCADE, username
tokens       -- id, owner, token, kind (api|inbox), label, expires_at, created_at
```

Migration runs automatically on startup via `CREATE TABLE IF NOT EXISTS`. No separate migration tool.
