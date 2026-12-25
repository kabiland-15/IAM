# The IAM contract (v1): what an application needs to know

This is the whole interface between the IAM service and an application (chess, or any app that comes later). An application depends
on **this document and standard JWT/HTTP**, never on IAM code or the IAM database. It answers, point by point, what the chess
README asked the IAM team for.

| Question | Answer |
|---|---|
| Token format | **JWT** (RFC 9068 access token), signed. The browser sends it as `Authorization: Bearer <token>` (a header, not a cookie) |
| Signing algorithm | **ES256** (ECDSA P-256 + SHA-256) only. `none`, HS*, RS* are never issued and must be refused |
| Public keys | `GET {issuer}/oauth2/jwks` (also named in `{issuer}/.well-known/openid-configuration` as `jwks_uri`) |
| Issuer (`iss`) | The IAM's public address, exactly as configured in `IAM_ISSUER`, no trailing slash. Dev: `http://localhost:9000` |
| Audience (`aud`) | One string, the **application's audience** (chess: `chess`). A token for another application must be refused |
| User id | claim `sub`: a random UUID, stable for life, never reused. Games belong to this |
| Display name | claim `name`, present **only** when the token was granted the `profile` scope |
| Lifetime | access token **5 minutes** by default (per client, 30 s .. 1 h); refresh token **14 days**, rotated on every use |
| Refresh | `POST {issuer}/oauth2/token` `grant_type=refresh_token`. Each refresh token works once; the next one is in the response |
| Where people sign in | the browser goes to `{issuer}/oauth2/authorize` (Authorization Code + PKCE S256). The IAM shows the sign-in page, or skips it when the person already has an IAM session (SSO) |

## Access token

Header: `{"alg":"ES256","typ":"at+jwt","kid":"<key id>"}`

| Claim | Meaning |
|---|---|
| `iss` | the issuer (must equal the configured issuer exactly) |
| `sub` | the person (UUID string) |
| `aud` | the application audience, a single string (a verifier must also accept a one-element array) |
| `exp`, `iat`, `nbf` | seconds since the epoch. Allow 30 s of clock skew |
| `jti` | unique token id |
| `scope` | space-separated scopes, e.g. `openid profile chess` |
| `client_id` | the OAuth client that asked for it (chess web board: `chess-web`) |
| `sid` | the IAM browser-session id the token hangs off |
| `tenant_id` | the tenant, a string (`"1"` unless the IAM runs several tenants) |
| `name` | display name, only with scope `profile` |

There are **no roles, permissions or e-mail address** in the token. They change faster than a token lives; ask the IAM (below).

A verifier **must**: pin the algorithm to ES256 (never read it from the token to choose a method), look the key up by `kid` in the
JWKS, check signature, `iss`, `aud`, `exp`, `nbf`, require `typ` = `at+jwt` and a non-empty `sub`. Refetch the JWKS (at most once a
minute) when the `kid` is unknown: that is how a key rotation reaches it. Keys are published before they sign, so a cached JWKS
is never caught out. Cache the JWKS for the `Cache-Control: max-age` it came with.

## JWKS

`GET {issuer}/oauth2/jwks` -> `{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","kid":"..","x":"..","y":".."}]}`.
More than one key is normal during a rotation.

## Signing in from a browser (a single-page app such as the chess board)

The chess board is a **public client**: no secret, PKCE required. Client id `chess-web`, registered with its exact redirect URIs.

1. Make a random `code_verifier` (43-128 characters of `A-Z a-z 0-9 - . _ ~`), `code_challenge = BASE64URL(SHA256(code_verifier))`, a random `state`, a random `nonce`.
2. Send the browser to
   `{issuer}/oauth2/authorize?response_type=code&client_id=chess-web&redirect_uri=<exact registered URI>&scope=openid%20profile%20chess&state=..&nonce=..&code_challenge=..&code_challenge_method=S256`
3. The IAM signs the person in (or recognises their session) and redirects to `redirect_uri?code=..&state=..`. Check `state`. A refusal comes back as `?error=..&error_description=..&state=..`.
   (A `redirect_uri` the IAM does not know is **never** redirected to: the person sees an error page on the IAM.)
4. Exchange: `POST {issuer}/oauth2/token`, `application/x-www-form-urlencoded`:
   `grant_type=authorization_code&code=..&redirect_uri=..&client_id=chess-web&code_verifier=..` ->
   `{"access_token":"..","token_type":"Bearer","expires_in":300,"refresh_token":"..","scope":"openid profile chess","id_token":".."}`
5. Call the application with `Authorization: Bearer <access_token>`.
6. Before `expires_in` runs out (or on a 401): `grant_type=refresh_token&refresh_token=..&client_id=chess-web` -> a new pair. **Replace the stored refresh
   token with the new one.** Using an old one again is treated as theft: the whole chain is revoked and the person signs in again.
7. Sign out: send the browser to
   `{issuer}/connect/logout?client_id=chess-web&id_token_hint=<id_token>&post_logout_redirect_uri=<registered URI>&state=..`
   (ends the IAM session; the other applications' tokens stop at their next refresh). Also `POST {issuer}/oauth2/revoke` with the refresh token.

Errors from the token endpoint are RFC 6749 JSON: `{"error":"invalid_grant","error_description":".."}` with HTTP 400 (401 for a failed client login).
The IAM answers CORS (`Access-Control-Allow-Origin`) for the origins of a client's registered redirect URIs on `/oauth2/token`,
`/oauth2/revoke`, `/oauth2/jwks`, `/userinfo` and the discovery document, so the page can call them directly.

## What an application's back end calls (the "adapter")

Local verification (above) is the normal path: no call per request, works while the IAM is down. Two calls give the IAM's live view.
Both need HTTP Basic authentication with a **confidential client of that application** (chess: `chess-api`), and the IAM derives the
application from who is calling: a client may only ask about tokens and people of **its own** application (anything else is `403`).

### Is this token still good? (RFC 7662, with the audience check done for you)

`POST {issuer}/api/iam/v1/token/introspect`, `Authorization: Basic base64(client_id:secret)`, JSON:

```json
{"token": "<access token>", "expected_audience": "chess"}
```

Active: `{"active":true,"sub":"..","client_id":"chess-web","aud":["chess"],"scope":"openid profile chess","exp":1790000000,"iat":..,"jti":"..","sid":"..","tenant_id":"1","iss":"..","token_type":"Bearer","name":"Ada"}`.
Anything else (expired, revoked, signed out, suspended, wrong audience, unknown) is exactly `{"active":false}`: no reason. This sees what local
verification cannot: a **revoked** token, a **signed-out** session, a **suspended** person, **revoked application access**.
Use it for sensitive actions, or on every request if you prefer immediacy to speed (cache a positive answer for at most 30 s).

### What may this person do here? (one call, everything)

`POST {issuer}/api/iam/v1/authorization/context` `{"subject":"<sub>","application":"chess","tenant_id":"1"}` ->

```json
{"active":true,"status":"ACTIVE","app_access":true,"name":"Ada Lovelace","tenant_id":"1",
 "roles":["CHESS_PLAYER"],"permissions":["chess.game.play"],"authz_version":3,"policy_epoch":1,"cache_ttl_seconds":30}
```

`POST .../authorization/check` `{"subject":"..","application":"chess","checks":[{"permission":"chess.game.play"},{"permission":"chess.game.delete","resource_type":"game","resource_id":"g-17"}]}`
-> `{"results":[{"permission":"chess.game.play","authorized":true},{"permission":"chess.game.delete","authorized":false}]}`. Many checks, one call.

`application` must be the caller's own application. Cache context answers for `cache_ttl_seconds`; `authz_version` changes whenever the
person's rights change.

## How an application is connected to the IAM (once)

On the IAM machine, with the CLI (see the README): register the application (`chess`, audience `chess`), its browser client
(`chess-web`, public, redirect URIs, scopes `openid profile chess`) and, if the back end wants the live calls, its confidential client
(`chess-api`). Give people access to it (`grant-access`), and roles if the application uses them. In the application: set the issuer,
the audience, and (optionally) the introspection client id and secret. That is all. **The application keeps its own database; it never
reads the IAM's, and the IAM never reads its.**

## Failure rules (all applications)

* A bad, expired or wrong-audience token is **401** (`WWW-Authenticate: Bearer`).
* If the IAM cannot be reached **and** no key is cached, answer **503**, never "allow". With keys cached, local verification keeps working.
* Never log a token. The IAM redacts `token`, `code`, `access_token`, `id_token` and `password` in URLs.
