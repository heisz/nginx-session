# Nginx HTTP Session Module

This module provides an integrated modular mechanism to verify/manage sessions
in Nginx through an external manager.  It does not locally manage session state
(yet), all requests are routed through the manager.  For each marked request
it:

1. finds a candidate session identifier in the request (cookie, query parameter,
   OAuth token or form field),
2. sends it to the manager over a small binary protocol on an Nginx *upstream*
   connection, and
3. translates the manager's reply into an Nginx action: an internal redirect,
   an HTTP 302, a `Set-Cookie`, streamed page content or an error.

All authentication logic, including login forms, SSO/SAML/OAuth flows and
session storage, lives in the manager and is selected by a named *profile*.
The module is the same for every deployment. Only the manager, profiles and
the Nginx configuration change.

### Building

The module needs to be built with the same build environment as the Nginx
server it will be used with.  From that source instance, based on the desired
module linking model, execute one of the following:

```sh
# Dynamic module
./configure --add-dynamic-module=/path/to/module ...
make modules

# Static module
./configure --add-module=/path/to/module ...
make
```
For a dynamic module, the module will need to be loaded into the Nginx server
using the following config entry:
`load_module modules/ngx_http_session_module.so;`.

## Module Operation

### Request Flow

```
 client ──HTTP──▶ Nginx location (session_redirect / session_verify / session_action)
                    │
                    │  1. extract session id (cookie/param/bearer/oauth/form)
                    │  2. build binary request [cmd|len24][strings...][body]
                    ▼
                 upstream ──TCP──▶ session manager (profile lookup)
                    ▲                     │
                    │  3. binary response │
                    └─────────────────────┘
                    │
                    │  4. translate response:
                    │     CONTINUE  → X-Accel-Redirect to <valid> (+ $ngxssn_* vars)
                    │     INVALID   → X-Accel-Redirect to <invalid> or 401
                    │     ESTABLISH → 302 Location + Set-Cookie (+ vars)
                    │     REDIRECT  → 302 Location
                    │     CONTENT   → 200 with manager-supplied body
                    │     ERROR     → <code> with manager-supplied HTML
                    ▼
                  client / internal location
```

Each of the three operational directives (`session_redirect`, `session_verify`,
`session_action`) installs the module's content handler for its location and
binds that location to a manager upstream. The handler builds the outbound
message and starts the upstream through `ngx_http_read_client_request_body`,
so the request body is fully read before anything is sent to the manager.

If `session_localcache` is enabled for a `session_redirect` or
`session_verify` location, a `CONTINUE` response is also recorded in a shared
memory zone (keyed by session id, matched against manager upstream, profile
and client address, holding the attribute set). A later request that hits an
unexpired entry skips steps 2-4 entirely: the attributes are attached and the
content handler issues the same internal redirect to *valid* that
X-Accel-Redirect would have done. A `session_action` for a session id removes
any cached entry before the action is sent to the manager. Only `CONTINUE` is
ever cached. Entries carry the configuration generation that stored them, so a
reload discards all existing entries.

### Session Identifier Discovery

The handler checks the following sources in order. It stops at the first one
that gives a **non-empty** value. Other options are not tried, even if the
first encountered value is invalid.

| Priority | Source                                   | Enabled by                          |
|----------|------------------------------------------|-------------------------------------|
| 1        | URL-encoded POST/PUT form field          | `session_form_parameter [name]`     |
| 2        | Cookie                                   | `session_cookie name`               |
| 3        | Query parameter                          | `session_parameter name`            |
| 4a       | `Authorization: Bearer <token>`          | `session_bearer [header]`           |
| 4b       | `access_token` query parameter           | `session_bearer [query]`            |
| 5a       | `Authorization: OAuth ...` (`oauth_token="..."` or bare token) | `session_oauth [header]` |
| 5b       | `oauth_token` query parameter            | `session_oauth [query]`             |

With no mode argument, `session_bearer` and `session_oauth` enable both
`header` and `query`.

**Form parameters.** `session_form_parameter name` checks the named field in
`application/x-www-form-urlencoded` POST/PUT bodies. With no argument, it
instead also checks the form body for the `session_parameter` name,
`access_token` (if bearer is enabled) and `oauth_token` (if OAuth is enabled).
This works through a REWRITE phase handler that reads the body before the
content phase runs. Using the directive in **any** location registers that
handler server-wide (it exits quickly in locations that do not use it). Two
more limits apply: a single `name=value` pair is capped at 2048 bytes, and
bodies buffered to a temp file are not scanned.

Parameter values are URL-decoded. Parameter names are compared literally, so
do not URL-encode them.

An identifier longer than 1024 bytes, or with any character outside letters,
digits, `_` and `.` (such as a decoded `%00`), is discarded and the request
proceeds as if none was found.

### Session Variables

The manager returns *session attributes* with `CONTINUE` and `ESTABLISH`
responses as a list of name/value pairs. The module stores them on the request
cleanup chain rather than in the module context, because the context is cleared
on internal redirects. They are exposed through the prefix variable:

```
$ngxssn_<name>
```

By convention, the variable $ngxssn_sid is always defined and contains the
session identifier created by the manager for the session.  Additional
variables may be defined according to the manager setup for integration with
other platforms (for example, a common configuration would be to return a user
identifier that can be used by an upstream system).  The variables survive the
internal redirect to the `valid` target. They can be used anywhere Nginx
accepts variables, such as `proxy_set_header`, `fastcgi_param`, `add_header`
or `log_format`. An unknown name, or a request with no session reply, gives
*not found*.

### Upstream Behaviour Notes

- **Keepalive**: every response sets `keepalive` and the length is exact, so
  `keepalive N;` in the `upstream` block is honoured. It is strongly
  recommended.
- **Buffering**: responses are not buffered. For `CONTENT` and `ERROR`
  responses the body is streamed straight to the client.  It is not intended
  to support large content returns.
- **Response size**: non-content responses (`CONTINUE`, `ESTABLISH`,
  `EXTERNAL_REDIRECT`, `LOGIN_REDIRECT`) must fit entirely in
  `session_buffer_size`. The default is one page, typically 4k. Profiles that
  return many or large attributes need a larger buffer.
- **POST bodies for actions**: a `session_action` location forwards the
  request body to the manager. The body must be in memory, so set
  `client_body_buffer_size` at least as large as the expected POST.
  Otherwise the module returns `507 Insufficient Storage`. Validate and
  verify requests never forward the body. It stays available for the
  redirected location.
- **Retries**: `next_upstream` is fixed at error+timeout, with no
  configurable tries or timeout.

## Wire Protocol

All multi-byte integers are in network (big-endian) byte order.

### Frame Header

Every message in both directions starts with a 4-byte header:

```
 0        1        2        3
+--------+--------+--------+--------+
|  code  |      payload length      |
+--------+--------+--------+--------+
```

- `code`: the command (module→manager) or response (manager→module) code.
- `payload length`: a 24-bit count of the bytes that follow the header. The
  maximum is `0xFFFFFF`

### String Encoding

Most fields are *length-prefixed strings*:

```
+--------+--------+-------- ... --------+--------+
|   len (uint16)  |   len bytes of data  |  0x00  |
+--------+--------+-------- ... --------+--------+
```

The length does **not** include the trailing NUL. The NUL is still required
in both directions (both sides validate it), so C code can use the data in
place. Exceptions are noted below.

### Commands (module → manager)

| Code   | Name                      | Directive          |
|--------|---------------------------|--------------------|
| `0x01` | `NGXMGR_VALIDATE_SESSION` | `session_redirect` |
| `0x02` | `NGXMGR_VERIFY_SESSION`   | `session_verify`   |
| `0x03` | `NGXMGR_SESSION_ACTION`   | `session_action`   |

All three use the same payload. `action`, `loginToken` and `data` appear only
for `SESSION_ACTION`:

```
[ action       ]  string  - action name from the directive (ACTION only)
  profileName     string  - manager profile name
  sessionId       string  - extracted session id/token, empty (len 0) if none
[ loginToken   ]  string  - pending login cookie value (ACTION only), empty
                            if session_login_cookie is not configured, "-" if
                            configured but the cookie is missing/invalid
  sourceIpAddr    string  - client address text (connection addr_text)
  request         string  - "<MTH> <unparsed URI incl. query>"
[ data         ]  raw     - POST body, remainder of frame (ACTION only)
```

`MTH` is a fixed 3-character method code followed by one space:

| Method | Code  | Method   | Code  | Method    | Code  |
|--------|-------|----------|-------|-----------|-------|
| GET    | `GET` | MKCOL    | `MCL` | LOCK      | `LCK` |
| HEAD   | `HED` | COPY     | `CPY` | UNLOCK    | `ULK` |
| POST   | `PST` | MOVE     | `MOV` | PATCH     | `PCH` |
| PUT    | `PUT` | OPTIONS  | `OPT` | TRACE     | `TRC` |
| DELETE | `DEL` | PROPFIND | `PFD` | (other)   | `UNK` |
|        |       | PROPPATCH| `PPT` |           |       |

Each string is limited to 65535 bytes. A longer element, such as a very long
URI, makes the module return `414 Request-URI Too Large`.

**Example** (`VALIDATE`, profile `web`, session `abc`, from `10.0.0.1`,
`GET /app`):

```
01 00 00 22                     header: VALIDATE, payload 34 bytes
00 03 'w' 'e' 'b' 00            profileName   (6 bytes)
00 03 'a' 'b' 'c' 00            sessionId     (6 bytes)
00 08 '1' '0' '.' ... '1' 00    sourceIpAddr  (11 bytes)
00 08 'G' 'E' 'T' ' ' '/' 'a' 'p' 'p' 00
                                request       (11 bytes)
```

### Manager Semantics per Command

- **VALIDATE**: the manager returns only `SESSION_CONTINUE` (valid) or
  `SESSION_INVALID`. The profile is never invoked.
- **VERIFY**: a valid session returns `SESSION_CONTINUE`. Otherwise the
  profile decides what to send back: usually `EXTERNAL_REDIRECT` or
  `LOGIN_REDIRECT` to a login or SSO endpoint, `CONTENT_RESPONSE` (a login
  page) or `ERROR_RESPONSE`.
- **ACTION**: always handed to the profile's action handler with the action
  name, the session ID, the pending login token and any POST data. It typically
  returns `SESSION_ESTABLISH` after a login, `SESSION_LOGOUT` after a logout,
  `EXTERNAL_REDIRECT`, `CONTENT_RESPONSE`, `STATUS_CONTENT_RESPONSE` (API/JSON
  results such as OAuth token responses and errors) or `ERROR_RESPONSE`.

### Responses (manager → module)

| Code   | Name                       | Payload                                   | Module action |
|--------|----------------------------|-------------------------------------------|---------------|
| `0x00` | `NGXMGR_RESPONSE_PENDING`  | (internal only, never sent)               | n/a |
| `0x01` | `NGXMGR_SESSION_INVALID`   | empty                                     | Internal redirect to `invalid` target, or `401` if none |
| `0x02` | `NGXMGR_SESSION_CONTINUE`  | string pairs: `sid`,*id*, name,value, ... | Internal redirect to `valid` target, set `$ngxssn_*` |
| `0x03` | `NGXMGR_SESSION_ESTABLISH` | string *url*, then pairs as for CONTINUE  | `302` to *url*, `Set-Cookie`, set `$ngxssn_*` |
| `0x04` | `NGXMGR_EXTERNAL_REDIRECT` | raw URL (no length, no NUL)               | `302` with `Location: <url>` |
| `0x05` | `NGXMGR_LOGIN_REDIRECT`    | string *token*, then raw URL (no length, no NUL) | `302` with `Location: <url>`, `Set-Cookie` pending login cookie |
| `0x06` | `NGXMGR_CONTENT_RESPONSE`  | uint16 type len + content-type + NUL (NUL not counted in the length), then raw body | `200`, given `Content-Type`, body streamed |
| `0x07` | `NGXMGR_ERROR_RESPONSE`    | uint16 HTTP status, then raw HTML body    | `<status>`, `text/html`, body streamed |
| `0x08` | `NGXMGR_STATUS_CONTENT_RESPONSE` | uint16 HTTP status, uint16 type len + content-type + NUL (NUL not counted in the length), then raw body | `<status>`, given `Content-Type`, `Cache-Control: no-store`, body streamed |
| `0x09` | `NGXMGR_SESSION_LOGOUT`    | raw URL (no length, no NUL)               | `302` with `Location: <url>`, `Set-Cookie` expiring the session cookie |
| `0x0A` | `NGXMGR_ERROR_UNKNOWN`     | (internal parse-error marker)             | `502` (invalid upstream header) |

Details:

- **CONTINUE** must contain an even, non-zero number of strings, each
  NUL-terminated. The module checks this before accepting the frame. The
  "redirect" is done by injecting an `X-Accel-Redirect` upstream header, so
  the `valid` target can be a named location (`@app`) or a URI.
- **ESTABLISH** must contain an odd number of strings: the URL followed by
  the pairs. If `session_cookie` is configured, the module sends:

  ```
  Set-Cookie: <session_cookie>=<sid value>; Path=/<session_cookie_flags>
  ```

  The cookie value is read at a fixed offset, so the first attribute's name
  **must be exactly `sid`** (3 bytes). If the request carried a pending login
  cookie, it is also cleared (see below).
- **LOGIN_REDIRECT** is an `EXTERNAL_REDIRECT` that also binds the eventual
  login response to the browser that started it. The token must be non-empty
  and use the same alphabet as session ids. If `session_login_cookie` is
  configured, the module sends:

  ```
  Set-Cookie: <session_login_cookie>=<token>; Path=/; HttpOnly; Secure; SameSite=None
  ```

  The browser returns this cookie on the cross-site POST from the IdP, and
  the module passes it to the manager as `loginToken` in the action. The
  attributes are fixed, not taken from `session_cookie_flags`, because a
  `Lax` or `Strict` cookie is not sent on a cross-site POST. Without
  `session_login_cookie`, no cookie is set and the action sends an empty
  `loginToken`, which tells the manager that the login is not bound.
- **LOGOUT** is an `EXTERNAL_REDIRECT` sent once the manager has terminated
  the session. If `session_cookie` is configured, the module also expires it
  (same path and `session_cookie_flags` as when it was set):

  ```
  Set-Cookie: <session_cookie>=; Path=/<session_cookie_flags>; Max-Age=0
  ```

  Any local cache entry for the session is also removed. The SAML profile's
  `logout` action (GET or POST) returns this, redirecting to its `logoutURL`
  (default `/`).
- **CONTENT** and **ERROR** bodies are the rest of the frame after their
  fixed fields. The body length is `payload length - 2 - type len` and
  `payload length - 2` respectively.
- **INVALID** with no `invalid` target produces an empty `401`. With a
  target, it is an internal redirect, not an HTTP redirect.

## Nginx Configuration Summary

### Manager Connection (http / server / location / if)

| Directive                         | Default    | Notes |
|-----------------------------------|------------|-------|
| `session_connect_timeout` *time*  | 60s        | Upstream connect timeout (Nginx caps at 75s) |
| `session_send_timeout` *time*     | 60s        | Between writes to the manager |
| `session_read_timeout` *time*     | 60s        | Between reads from the manager |
| `session_buffer_size` *size*      | page size  | Must hold the whole non-content response |
| `session_socket_keepalive` on\|off| off        | `SO_KEEPALIVE` on manager sockets |

Define the manager itself as a standard `upstream` block and refer to it by
name (or give `host:port` directly).

When both run on the same host, prefer a Unix domain socket. Verify that the
specified directory is not externally writable to prevent impersonation.
Specify `unix: <sockname>` in the `upstream` block and that `socketGroup`
is specified in the configuration to include the Nginx worker process account.

```
"service": {
    "bindAddress": "unix:/run/ngxsessmgr.sock",
    "socketGroup": "www-data"
}
```

### Session Identification (http / server / location / if)

| Directive                                  | Notes |
|--------------------------------------------|-------|
| `session_cookie` *name*                    | Cookie to read, and to set on `ESTABLISH` |
| `session_cookie_flags` *flag* ...          | Any of `httponly`, `secure`, `samesite[=none\|lax\|strict]` (bare `samesite` = `None`). Set once per context |
| `session_login_cookie` *name*              | Pending login cookie, binds external logins to the browser (login CSRF). Independent of `session_cookie` |
| `session_parameter` *name*                 | Query parameter holding the session ID |
| `session_bearer` [`header`] [`query`]      | RFC 6750 bearer token / `access_token` |
| `session_oauth` [`header`] [`query`]       | RFC 5849 `OAuth` header / `oauth_token` |
| `session_form_parameter` [*name*]          | Form-body lookup (see above, registers a global rewrite handler) |

All of these are inherited from the enclosing context.

### Local Session Cache

| Directive                         | Context                     | Default | Notes |
|-----------------------------------|-----------------------------|---------|-------|
| `session_localcache` *time*       | http / server / location / if | 0 (off) | Cache valid sessions for *time*; keep short (burst handling only, does not refresh the manager idle timer) |
| `session_localcache_zone` *size*  | http                        | 1m      | Shared memory zone for the cache, oldest eviction when full |

### Session Operations (location / if; one per location)

| Directive | Command | Behaviour |
|-----------|---------|-----------|
| `session_redirect` *upstream* *profile* *valid* [*invalid*] | VALIDATE | Pure gate: valid → *valid*, else → *invalid* or 401 |
| `session_verify` *upstream* *profile* *valid* [*invalid*]   | VERIFY   | Valid → *valid*. Otherwise the profile responds (login redirect, page, error) |
| `session_action` *upstream* *profile* *action*              | ACTION   | Runs the named profile action (login, logout, SSO callback, ...) |

*valid* and *invalid* are Nginx internal redirect targets, normally private
named locations such as `@app` or `@login`. Only one operation directive (or
`session_status`) is allowed per location.

`session_status` *upstream* is accepted and binds the upstream, but the
status console is not implemented yet.

### Example

```Nginx
load_module modules/ngx_http_session_module.so;

http {
    upstream session-manager {
        server 127.0.0.1:5344;
        keepalive 64;
    }

    server {
        listen 443 ssl;
        server_name app.example.com;

        # Session identification (inherited by all locations below)
        session_cookie sid;
        session_cookie_flags httponly secure samesite=lax;
        session_bearer header;

        # Manager response must fit, increase if many attributes are returned
        session_buffer_size 16k;

        # Protected application: manager decides login redirect if invalid
        location /app/ {
            session_verify session-manager web @app;
        }
        location @app {
            proxy_set_header X-Session-Id $ngxssn_sid;
            proxy_set_header X-Session-User $ngxssn_user;
            proxy_pass http://127.0.0.1:8080;
        }

        # Simple gate with a local fallback for unauthenticated access
        location /api/ {
            session_redirect session-manager api @api @noauth;
        }
        location @api    { proxy_pass http://127.0.0.1:8081; }
        location @noauth { return 401; }

        # Login form submission / SSO callback handled by the profile
        location = /login {
            client_body_buffer_size 64k;
            session_action session-manager web login;
        }
        location = /logout {
            session_action session-manager web logout;
        }
    }
}
```

A deployment driven entirely by actions, such as an SSO proxy where each
step of the flow is a separate endpoint, uses only `session_action`
locations that share one profile. The manager returns `CONTENT_RESPONSE`
pages, such as auto-POST forms or selection pages, and `EXTERNAL_REDIRECT`
responses between the steps.
