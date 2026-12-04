# fuse

**Password-reset tokens that expire and burn on first use — reset-link replay proven blocked both ways in CI.**

A reset link is a bearer credential. Let the token never expire and an old link —
sitting in an inbox, a proxy log, a browser history — stays valid forever; let it
be used more than once and anyone who observes it can reset the account again
later (CWE-640). A correct token is **single-use** and **short-lived**: it burns
on first use. `fuse` shows the naive token being replayed and never expiring,
then shows the safe one closing both — on every push.

```
consume_unsafe(tok); consume_unsafe(tok)   ─► "alice", "alice"  (reusable)   → REPLAY (the risk)
consume_unsafe(stale tok)                   ─► "carol"           (no expiry)   → STALE (the risk)
consume_safe(tok, now); consume_safe(tok, now) ─► "bob", None    (burns once)  → SINGLE-USE
consume_safe(tok, now=901)  [ttl=900]       ─► None              (expired)      → TTL ENFORCED
consume_safe(tok, now=899)                   ─► "dave"            (fresh)        → OK
```

## How it works

[`fuse.py`](fuse.py) — `ResetStore`:

- **`issue(user, now)`** — mints a `secrets.token_urlsafe(32)` (unpredictable,
  distinct) and records when it was issued.
- **`consume_safe(token, now)`** — returns the user only if the token exists, is
  unused, and `now - issued_at <= ttl`; then sets `used = True` so a second call
  returns `None`.
- **`consume_unsafe`** — looks the token up and returns the user with no expiry
  or single-use check, included only to demonstrate the abuse in the tests.

Time is passed in (`now`) so the TTL and replay behaviour are tested
deterministically, with no sleeps.

## Run it

Requires Docker.

```bash
bash tests/run_reset.sh
```

Expected tail:

```
 fuse reset token: 9 passed, 0 failed
```

## Layout

```
fuse.py            ResetStore.issue + consume_safe (single-use + TTL) + consume_unsafe (the demo)
tests/test_fuse.py the two-way proof (naive is reusable/immortal, then burns + expires; fresh token works once)
tests/run_reset.sh runs it in a pinned Python image
.github/workflows/ CI: the reset-token proof + shellcheck
```

## Limits (what this does and does not prove)

- **Store a hash of the token, not the token.** A reset-token table is a
  credential store; keep `sha256(token)` so a database read doesn't hand out live
  links. Compare in constant time.
- **Invalidate siblings and on password change.** Issuing a new reset token
  should invalidate earlier ones, and completing any reset (or password change)
  should burn all outstanding tokens for that user.
- **Pair with rate limiting and uniform responses.** Throttle reset requests
  (companion `weir` repo) and don't reveal whether the email exists (companion
  `mirror` repo) — the token lifecycle is one layer of the flow.
- **`consume_unsafe` is a teaching device** that must never ship.

## License

MIT — see [LICENSE](LICENSE).
