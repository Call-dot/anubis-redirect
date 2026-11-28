# Anubis-gated redirect

A Cloudflare Worker that puts an [Anubis](https://anubis.techaro.lol/) proof-of-work
challenge in front of a redirect. Visitors must solve the challenge before they are
sent on to the destination.

## How it works

1. `GET /` with no valid auth cookie → serves the challenge page.
2. The page spawns a Web Worker that brute-forces a nonce such that
   `sha256(challenge + nonce)` starts with `DIFFICULTY` hex zeros.
3. The result is submitted to `/.within.website/x/cmd/anubis/api/pass-challenge`.
4. The Worker re-computes the hash, checks the leading zeros, and issues an
   HMAC-signed `within.website-x-cmd-anubis-auth` cookie (1 hour).
5. Subsequent requests with a valid cookie get a `302` to the destination.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` | Challenge page, or `302` to target if already verified |
| `GET` | `/.within.website/x/cmd/anubis/api/make-challenge` | JSON `{challenge, rules}` + challenge cookie |
| `GET` | `/.within.website/x/cmd/anubis/api/pass-challenge` | Validate PoW, set auth cookie, redirect |

## Configuration

Edit the constants at the top of `src/index.js`:

- `TARGET` — where to redirect (currently `https://example.com/`)
- `DIFFICULTY` — leading hex zeros required (default `4`, ~65k hashes)
- `AUTH_TTL` — auth cookie lifetime in seconds

The HMAC signing key comes from the `ANUBIS_SECRET` secret binding.

## Deploy

```sh
wrangler secret put ANUBIS_SECRET   # any long random string
wrangler deploy
```

## Note on fidelity

The upstream Anubis is a Go reverse proxy. This Worker reimplements its challenge
protocol (endpoint paths, SHA-256 leading-zero PoW, cookie names) so the same
client-side flow works, but it is not the upstream binary. If you need the real
Anubis, run it in front of an origin (container, VM, or Cloudflare Tunnel).
