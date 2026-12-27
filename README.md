# pbin

Self-hosted pastebin. Text and files. Multi-user. Go + SQLite, single binary.

## Overview

pbin stores current paste content on disk — text pastes become `.txt` files, binary input becomes `.bin` files, other uploads keep their original extension. Files are bucketed by owner then by the first two characters of the paste ID (`uploads/{username}/ab/abXXXXXX.ext`), keeping any single directory manageable at scale. The SQLite database holds metadata, archived text revision bodies, and archived image revision file paths.

Pastes are private by default. Visibility is per-paste and can be toggled by the owner or an admin. Pastes can also be shared with specific users (read access without making them public).

Content is rendered inline when possible. Markdown files (`.md`, `.markdown`, `text/markdown`) are rendered server-side to sanitized HTML with a Rendered/Source toggle and external images stripped. Other text and code files display in `<pre>` with syntax highlighting. Binary files show as an xxd-style hex dump (capped at 64 KB) with a download button. Text-based pastes can be edited in-place by their owner or an admin (body, title, and filename/extension), with owner/admin-only revision history, unified diffs, and restore. Raster image pastes (PNG, JPEG, WebP, GIF, BMP) show an inline preview and can be **annotated** in the browser by their owner or an admin — crop, rectangle, circle/ellipse, arrow, text, and opaque redaction (black/grey/white fill) — with each save stored as a new revision. Expired pastes are visually dimmed in the admin list and purged automatically by a background reaper (hourly).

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
- Browser sessions: HMAC-signed cookie, configurable sliding TTL via `session_ttl_days` (default 7 days; refreshed periodically on authenticated requests) capped by `session_max_age_days` (default 30 days), with server-side revocation on logout
- API access: bearer tokens stored hashed (SHA-256) in the `tokens` table (`kind = api`) and displayed once on creation
- Inbox uploads: bearer tokens with `kind = inbox` (write-only, no read access)
- All token auth goes through the DB; config-file tokens are seeded at startup via `INSERT OR IGNORE` and can be managed (revoked, extended) from the UI

## Setup

### Docker

```sh
cp config.yaml.example config.yaml
# edit config.yaml — set secret_key, add users, set password hashes
printf '%s\n' "yourpassword" | go run ./cmd/pbin hash-password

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
# sandbox_base_url: "https://raw.pbin-usercontent.example"  # optional isolated preview origin (separate domain preferred)
# sandbox_listen_addr: "127.0.0.1:8081"                   # optional dedicated listener for sandbox_base_url
database_path: "/data/pbin.db"
uploads_dir: "/data/uploads"
max_file_size: 26214400                 # bytes, default 25 MB
session_ttl_days: 7                     # sliding session TTL in days, default 7
session_max_age_days: 30                # absolute max session lifetime in days, default 30
inbox_max_per_minute: 30                # max uploads per IP per minute to /inbox, default 30
inbox_max_per_token_per_day: 200        # max uploads per inbox token per 24h across all IPs, default 200
min_free_disk_mb: 100                   # pause writes below this free space on uploads_dir (0 = disable), default 100
max_revisions: 50                       # max archived revisions kept per paste, default 50
raw_inline_html: false                  # serve HTML/XHTML/XML/SVG inline on /raw (default false = text/plain)
trusted_proxies: []                     # CIDRs/IPs allowed to set X-Real-IP / X-Forwarded-Proto (loopback always trusted)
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
| `sandbox_base_url` | — | optional isolated origin (different origin from `base_url`) for sandboxed HTML/XHTML/XML/SVG previews |
| `sandbox_listen_addr` | — | optional dedicated listener serving only the sandbox preview mux (`GET /p/{id}`); requires `sandbox_base_url` |
| `database_path` | `/data/pbin.db` | |
| `uploads_dir` | `/data/uploads` | created on startup (`0700`) |
| `max_file_size` | 26214400 | 25 MB |
| `session_ttl_days` | 7 | sliding session cookie lifetime in days |
| `session_max_age_days` | 30 | absolute maximum session lifetime in days |
| `inbox_max_per_minute` | 30 | rate limit per IP for unauthenticated `/inbox` uploads |
| `inbox_max_per_token_per_day` | 200 | rate limit per inbox token per 24 hours across all IPs |
| `min_free_disk_mb` | 100 | minimum free space (MB) required on `uploads_dir` before accepting writes (`0` disables) |
| `max_revisions` | 50 | maximum archived revisions retained per paste |
| `raw_inline_html` | `false` | `false` normalizes HTML/XHTML/XML/SVG/`text/xsl` on `/raw` to `text/plain; charset=utf-8`; `true` serves inline under a script-less CSP sandbox (see Security caveats) |
| `trusted_proxies` | `[]` | CIDRs/IPs trusted for proxy headers (add Docker bridge subnet if proxying from host nginx) |
| `base_url` | derived from request | recommended in production |
| `secret_key` | — | required, min 32 chars |

## API

All write endpoints require `Authorization: Bearer <token>` with an `api`-kind token, or a valid session cookie (browser-based uploads).

### POST /api/paste

Create a paste. Accepts `multipart/form-data`.

| Field | Type | Notes |
|---|---|---|
| `body` | string | Text content |
| `file` | file | File upload (takes priority over `body`) |
| `filename` | string | Optional filename for `body` uploads (e.g. `notes.md`) |
| `title` | string | Optional |
| `public` | bool | Default: `false` |
| `ttl_days` | int | Optional expiry in days |

Response: `{"id": "abc12345", "url": "https://example.com/p/abc12345"}`

### PUT /api/paste/:id

Edit a text-based paste in place, or rename (`title` and/or `filename`) any paste including images and binary files (owner or admin only). For text pastes, archives the previous version in `paste_revisions` when anything changes. Accepts `multipart/form-data` or `application/x-www-form-urlencoded`.

| Field | Type | Notes |
|---|---|---|
| `body` | string | Updated text content (text pastes only; must be printable text, capped at `min(max_file_size, 2 MB)`; metadata-only renames still work on larger pastes) |
| `title` | string | Optional updated title |
| `filename` | string | Optional updated filename/extension (e.g. `notes.md` or `photo.png`) |

Response: `{"ok": true, "id": "abc12345", "changed": true, "rev": 2, "url": "..."}`

### GET /api/paste/:id/revisions

List archived revisions for a paste (owner or admin only).

### DELETE /api/paste/:id/revisions

Permanently delete all archived revisions (and any archived image files on disk) for a paste while keeping the current version intact (owner or admin only). Useful after redacting an image.

### GET /api/paste/:id/revisions/:rev

Fetch a specific archived revision including its body (owner or admin only).

### PUT /api/paste/:id/image

Replace an image paste's content with an edited image (owner or admin only); used by the in-browser annotator. `multipart/form-data` with a single `file` field containing a PNG, JPEG, or WebP (validated by decoding). The previous file is kept as an archive path next to the new file and recorded as a file-backed revision. If the format changes (e.g. a GIF edited and saved as PNG) the filename extension follows.

```json
{"ok": true, "id": "aB3xYz12", "changed": true, "rev": 2, "url": "https://paste.example.com/p/aB3xYz12"}
```

### POST /api/paste/:id/restore/:rev

Restore an archived revision as the current content (owner or admin only). Saves the pre-restore state as a new revision.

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
chmod 600 ~/.config/pbin/rc
# or use env vars: PBIN_URL, PBIN_TOKEN, PBIN_INBOX_TOKEN, PBIN_RC (custom rc path)

# Upload
echo "hello" | pbin                    # paste stdin
echo "# hi" | pbin -f notes.md         # paste stdin as Markdown
pbin file.txt                          # paste a file
pbin -t "title" -p file.txt            # titled, public
pbin -x 7 file.txt                     # expires in 7 days
pbin --id-only file.txt                # print only the paste ID
git diff | pbin -t "current diff"

# Edit (text pastes) or rename (any paste, including images/binaries)
pbin edit abc12345                     # open in $VISUAL / $EDITOR
pbin edit abc12345 updated.md          # replace content from file
echo "new" | pbin edit abc12345        # replace content from stdin
pbin edit abc12345 -t "New" -f doc.md  # update title and/or filename

# Delete
pbin -d abc12345

# Sharing
pbin share abc12345                    # list who has access
pbin share abc12345 -a bob             # grant bob access
pbin share abc12345 -r bob             # revoke bob's access
```

If only `PBIN_INBOX_TOKEN` is set (no `PBIN_TOKEN`), the CLI operates in inbox-only mode: uploads work as normal but are always private, and delete/edit/share/`--public` are unavailable. Useful for machines that should only be able to drop files, not manage them.

**TLS note (explicit, non-negotiable, permanent feature):** `pbin-cli` intentionally clears `ssl.VERIFY_X509_STRICT` while keeping `ssl.create_default_context()` full CA chain validation, hostname verification, expiry checks, and v3 `CA:TRUE` enforcement enabled. Python 3.13+ enables OpenSSL's strict X.509 flag by default, which rejects legitimate self-hosted, homelab, internal, and appliance CAs (for example, `"Path length given without key usage keyCertSign"`). This relaxation is permanent and intentional.

---

## Viewing pastes

| URL | Notes |
|---|---|
| `/p/:id` | Rendered view (Markdown rendered server-side with `?view=source` toggle). Private pastes require session or API token. |
| `/p/:id?rev=N` | View archived revision `N` (owner or admin only). |
| `/p/:id/raw?rev=N` | Raw content of archived revision `N` (owner or admin only); used to preview old image versions. |
| `/p/:id?diff=1` | View unified diff against previous revision (owner or admin only; combine with `rev=N` or `diff=latest`). |
| `/p/:id/raw` | Inline when possible, download for binary. See security section. |
| `/p/:id/download` | Forced download (`Content-Disposition: attachment`). |
| `/p/:id/qr` | QR code PNG (256px) encoding the paste URL. `?for=view\|raw\|download` selects target. Same access rules as viewing. |

Logged-in owners see visibility and sharing badges on the paste view, and can toggle public/private inline without returning to the admin index. Image pastes offer an **annotate** button (see below). Non-text pastes (images, binary files, etc.) offer a **rename** button to change title and filename without creating a revision. Text-based pastes also offer an inline **edit** button and (once edited) an owner/admin-only **history** panel with revision viewing, unified diffs, and non-destructive restore. A QR button opens a modal with tabs for view / raw / download.

---

### Image annotation

The annotator (`static/imgedit.js`) is plain canvas, no dependencies. Edits are non-destructive while open (shapes are an object list; crop is a viewport; undo/redo via snapshots) and are flattened only on save, so redactions really replace pixels and EXIF/metadata is dropped. PNG/JPEG/WebP are re-saved in their own format; GIF/BMP (first frame) are saved as PNG. Image revisions have no text diff; view and restore work as for text.

Shortcuts: `V` select/move, `C` crop, `R` rectangle, `O` ellipse (`Shift` = circle/square), `A` arrow, `T` text (double-click a text with select to edit), `X` redact, `Del` delete selected, `Ctrl+Z` / `Ctrl+Shift+Z` undo/redo, `Ctrl+S` save, `Esc` deselect/close.

> **Redaction and history:** the unredacted original stays in revision history (owner/admin only — never served to public/shared viewers). Use the **purge history** button (or `DELETE /api/paste/:id/revisions`) after saving to permanently remove archived revisions while keeping the redacted version, or delete the paste and re-upload.

## Security

All `/p/:id/raw` responses include:

- `Content-Security-Policy: sandbox; default-src 'none'; img-src data:; frame-ancestors 'none'` — document is isolated from the main origin; scripts cannot execute; no outbound network requests (prevents IP leakage via remote images); inline data-URI images are allowed; framing is disallowed
- `X-Content-Type-Options: nosniff` — browser cannot promote content type via sniffing

Rendered Markdown on `/p/:id` is converted server-side with `goldmark` (raw HTML disabled) and sanitized with a strict `bluemonday` policy that strips `<img>`, `<script>`, `<style>`, `<iframe>`, and non-`http`/`https`/`mailto` link schemes, paired with a strict `Content-Security-Policy` restricting `img-src 'self' data:` so remote images cannot leak viewer IPs.

API tokens are stored hashed (SHA-256) in SQLite and displayed only once upon creation (carried across the creation redirect in an AES-256-GCM encrypted short-lived flash cookie); inbox tokens remain visible in `/admin/tokens` so their upload URL can be copied.

Disposition and content-type normalisation on `/raw`:
- `text/html`, `application/xhtml+xml`, `text/xml`, `application/xml`, `image/svg+xml`, `text/xsl`, and `*+xml` → when `raw_inline_html` is `false` (default), normalized to `text/plain; charset=utf-8`, `inline`, keeping `/raw` byte-exact for `pbin-cli` and bulk ZIP downloads. When `raw_inline_html` is explicitly set to `true`, served `inline` with their real content type under a script-less CSP sandbox (`sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; object-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'`).
  > **Note:** Setting `raw_inline_html: true` without `sandbox_base_url` allows `<meta http-equiv="refresh">` redirects in top-level `/raw` views (which browsers do not block under CSP `sandbox`), enabling phishing redirects on the main domain and viewer IP leaks.
- Other `text/*`, `image/*`, PDF, JSON → served with original type, `inline`
- Other text-like types (`application/x-ruby`, `application/x-sh`, etc.) → served as `text/plain`, `inline`
- Everything else → `attachment` (forced download)

### Isolated sandbox preview origin (`sandbox_base_url`)

To preview HTML/XHTML/XML/SVG pastes safely without modifying `/raw` or serving untrusted markup on the main origin, set `sandbox_base_url` to a separate origin (ideally a separate registrable domain, e.g. `https://raw.pbin-usercontent.example`):
- Exposes **only** `GET /p/{id}` (all other routes return `404`), either via `Host`-header dispatch or a dedicated `sandbox_listen_addr` listener. Requires `base_url` to be configured with a different origin.
- Always sends `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Content-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; object-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'`.
- Forces `charset=utf-8` on served markup, strips navigation directives (`<meta http-equiv="refresh">`, `<meta charset>`, `<link>`, `<base>`) via script-disabled HTML parsing and `<?xml-stylesheet?>`/nav elements from XML/XHTML/SVG previews (malformed XML or files larger than 2 MB fall back to `text/plain; charset=utf-8`). `/p/{id}/raw` on the main origin stays byte-exact `text/plain`.
- Private and shared pastes get a short-lived (60s) HMAC-signed `?exp=&sig=` preview URL scoped to the paste ID and `updated_at`; `?sig=` query strings are redacted from pbin's access logs.

---

## Admin UI

`/admin` — requires session login.

- Paste list with visibility toggle, share management, delete, expiry extension
- Expired pastes are visually dimmed with a red `expired` badge
- Each manageable row has a days input (default 7) and `+` button to extend expiry; extension adds to the existing expiry if it's still in the future, otherwise from now
- Shared pastes from other users appear in the list (controls hidden for non-owners)
- Collapsible upload form with drag & drop and clipboard paste (`^V`)
- Inbox URLs shown blurred (reveal on hover)
- Responsive: table layout on desktop, card layout on mobile with inline actions

**Pagination:** The paste list uses paginated navigation: **← prev · Page [N ▼] / total · next →**. The page dropdown allows direct jump to any page. Click **load all** to load up to 500 pastes at once for bulk operations.

**Bulk operations (desktop):** click "load all" to load up to 500 pastes (capped with a warning if exceeded). Select rows with checkboxes, then use the sticky toolbar to:
- Delete selected
- Make public / make private
- Share with / unshare from a user (dropdown of available users)
- Download as zip (assembled client-side, no compression)

The toolbar shows live progress (`x/y`) and stays visible while scrolling.

`/admin/tokens` — create and revoke tokens.

- `api` tokens: full read/write API access (hashed in DB, shown once on creation)
- `inbox` tokens: write-only, for `/inbox/:token`
- Optional label and expiry date per token
- Click a token value to copy to clipboard
- Admins see all users' tokens (API tokens remain masked by prefix)

`/admin/paste/:id/share` — manage per-paste read access grants.

`/admin/paste/:id/extend` (`POST`) — extend expiry. Body: `days=N`.

---

## Background reaper

A goroutine runs on startup and then every hour, calling:
1. `store.PurgeExpired()` — inside a transaction, collects IDs and file paths of expired pastes and their archived revisions, deletes those rows, commits, and removes the files from disk
2. `users.PurgeRevokedSessions()` — cleans up expired logout revocation entries

Logged at info level when anything is purged.

---

## Reverse proxy

```nginx
server {
    listen 443 ssl;
    server_name paste.example.com;
    client_max_body_size 50M;
    add_header Strict-Transport-Security "max-age=63072000" always;

    # Prevent inbox tokens from being written to nginx access logs in plaintext.
    location ^~ /inbox/ {
        access_log off;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Real-IP $remote_addr;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Real-IP $remote_addr;
    }
}

# Optional: isolated sandbox preview vhost (requires sandbox_base_url; point at
# sandbox_listen_addr if configured, otherwise http://127.0.0.1:8080).
server {
    listen 443 ssl;
    server_name raw.pbin-usercontent.example;
    access_log off;
    add_header Strict-Transport-Security "max-age=63072000" always;

    location / {
        proxy_pass http://127.0.0.1:8081;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

When running pbin in Docker behind a host reverse proxy, traffic reaches the container from the Docker bridge gateway rather than `127.0.0.1`. Pin `trusted_proxies` in `config.yaml` to your reverse proxy's specific IP (for example `["172.17.0.1/32"]`) or place pbin and the proxy on a dedicated Docker network instead of trusting the entire bridge subnet, so sibling containers cannot spoof `X-Forwarded-For`, `X-Real-IP`, or `X-Forwarded-Proto`. Reverse proxies should always overwrite `X-Real-IP` and append to `X-Forwarded-For`.

Note that `X-Forwarded-For` takes precedence over `X-Real-IP` when resolving client IPs, so any trusted reverse proxy must overwrite or append to `X-Forwarded-For` rather than setting only `X-Real-IP` (otherwise a client-supplied `X-Forwarded-For` can bypass rate limits). For internet-facing instances, add reverse-proxy rate limiting (e.g. nginx `limit_req` or fail2ban) on `/admin/login` (to protect bcrypt capacity against distributed login spraying) and on `/p/` routes (which perform uncached Markdown rendering, ZIP inspection, sandbox HTML parsing, and QR code generation). In Docker (`docker-compose.yml`), `/tmp` is mounted as a `128M` tmpfs; increase it proportionally if you raise `max_file_size` above the default 25 MB.

---

## Tests

End-to-end tests live in `tests/` and run against a real server with a temp SQLite DB:

```sh
go test ./tests/... -v
```

The suite covers: auth, paste creation and access control, raw/download/QR endpoints, inbox, sharing, delete, token management, user management, admin index, expiry, the background reaper, content-type detection, security header invariants, Markdown rendering & sanitization, text paste editing, image annotation saves, and owner/admin-only revision history/diffs/restore.

---

## Database schema

```sql
pastes           -- id, owner, title, body (legacy), filename, content_type,
                 --   file_path, file_size, public, expires_at, created_at,
                 --   updated_at, updated_by, source_token_id
paste_shares     -- paste_id → pastes(id) ON DELETE CASCADE, username
paste_revisions  -- id, paste_id → pastes(id) ON DELETE CASCADE, rev, title,
                 --   filename, content_type, body, body_size, edited_by, created_at,
                 --   file_path, file_size (set for archived image revisions)
tokens           -- id, owner, token (SHA-256 for api), token_prefix, kind (api|inbox),
                 --   label, expires_at, revoked_at, created_at
users            -- username, password_hash, admin, disabled, created_at
revoked_sessions -- jti, expires_at
```

Migration runs automatically on startup via `CREATE TABLE IF NOT EXISTS` and additive `ALTER TABLE` statements. No separate migration tool.

## LLM disclosure

No LLMs were harmed during development of this software.

But, I also haven't written a single line of it[^1]; this is all iterated on with Claude and Gemini Neon High.

[^1]: Except for the disclosure itself, obviously.
