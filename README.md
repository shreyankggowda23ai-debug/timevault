# TimeVault

**Secrets that destroy themselves.**

TimeVault is a local, self-destructing secret-drop store. You stash a
secret with a time-to-live and/or a view-limit; whoever you hand the
link ingredients to (entry id + one-time token) can read it — and
after N views, or N seconds, the entry is **deleted from the vault
permanently**. No accounts, no server, no network. Pure Python
standard library.

Think: sending an API key to an agent or teammate without it living
forever in chat history, screenshots, and shell scrollback.

## Quick start

```bash
pip install .
# store a secret with a 1-hour life and 3 reads max (stdin mode)
printf 'sk-demo-1234' | timevault create --stdin --ttl 3600 --max-views 3 --label "ci-key"

# stored output looks like:
#   Stored. Save this token now - it is shown once and never stored:
#     entry: X7k... 
#     token: abc...   <-- the only key that can decrypt it
#     read:  timevault get X7k... --token abc...
#     expires: ...    max_views: 3

timevault get X7k... --token abc...   # prints the secret, consumes one view
timevault list                        # metadata only (no secrets, no tokens)
timevault burn X7k...                 # destroy immediately
timevault purge                       # sweep expired entries
timevault demo                        # 30-second end-to-end proof
```

Without installing (from a clone):
`PYTHONPATH=src python -m timevault demo`

## How it works

- The database (`~/.timevault/vault.db`, SQLite) stores each secret
  encrypted with a per-entry key derived from a random **token**.
- The token is shown to you **once** at creation and is **never
  written to disk**. Lose it, and the entry is unreadable forever —
  by design.
- Reads are counted. When views reach `max_views`, or the clock
  passes `expires_at`, the row is deleted in the same operation.
- Encryption: SHA-256 keystream XOR + HMAC-SHA256 integrity tag,
  random 16-byte nonce per entry (`src/timevault/store.py`).

## Python API

```python
from timevault import Vault

v = Vault("vault.db")
entry_id, token, expires = v.create("sk-demo-1234", ttl_seconds=3600, max_views=3, label="ci-key")
print(v.read(entry_id, token))   # consumes one view
v.burn(entry_id)                 # destroy now
v.purge_expired()                # sweep
```

## Commands

| Command | What it does |
|---|---|
| `timevault create [--ttl SEC] [--max-views N] [--label S] [--stdin]` | Store a secret; prints entry id + one-time token |
| `timevault get <entry> [--token T]` | Read once (consumes a view); wrong token = error, no view burned... see limits |
| `timevault list [--json]` | List metadata (ids, labels, views, expiry) — never secrets |
| `timevault burn <entry>` | Destroy an entry immediately |
| `timevault purge [--json]` | Delete all expired entries |
| `timevault demo` | Self-contained proof: 1-view secret reads once, then is gone |

## Honest limits (read this)

- **Local means local.** TimeVault protects against secrets lingering
  in chats/logs/backups of *other* tools. Anyone with the database
  file **and** the token can read entries; anyone with the DB file
  alone cannot (token is never stored), but can delete it.
- **KDF-grade? No.** The key derivation is SHA-256 of a 24-char
  URL-safe random token (~144 bits of entropy) — brute force is
  not the attack; token leakage is. Treat tokens like passwords.
  For high-value secrets use a real KMS/vault (age, Vault, cloud KMS);
  TimeVault is for ephemeral handoffs and agent workflows.
- A **failed** decrypt (wrong token) does not consume a view —
  correct for typos, but it means views-limit is not a brute-force
  throttle. Tokens are long enough that this is acceptable here.
- Expiry is checked on read/list/purge — there is no background
  sweeper daemon. Expired rows are destroyed at first touch.
- Deletion is SQLite `DELETE`; on SSDs/forensic recovery, "deleted"
  is a logical guarantee, not a physics guarantee.

## Layout

```
src/timevault/
  store.py   # encryption + SQLite vault (create/read/burn/purge/list)
  cli.py     # argparse CLI
tests/       # vault lifecycle + CLI suites (unittest)
```

MIT licensed. No telemetry, no accounts, no phone-home.
