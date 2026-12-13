# audit-log — tamper-evident security audit log

> Part of the [Argus](https://github.com/Argus-Lib) security family.

A hash-chained, append-only audit log. Each entry links to the previous via
`HMAC(secret, seq|ts|event|canonicalJSON(data)|prev)`, so any tampering,
deletion, or reordering is detectable. Every language reproduces the same chain
from the shared [`spec/vectors`](spec/vectors).

## Layout

```
audit-log/
├── spec/vectors/        # canonical-JSON cases + a 3-entry chain (hashes)
├── node/                # TS reference (AuditLog, append/verify, canonical JSON)
├── python/  go/  rust/  php/  ruby/   # ports, identical hashes
├── java/  cpp/  zig/    # skeletons
```

## Node quick start

```ts
import { AuditLog } from "@argus/audit-log";

const log = new AuditLog(process.env.AUDIT_SECRET);
log.append("login",  { user: "alice", ip: "1.2.3.4" });
log.append("delete", { user: "bob", target: "order-9" });

log.verify();    // -1 = intact; otherwise index of first bad entry
```

Persist `entries` to any append-only store (file, DB, WORM bucket). Re-hydrate an
`AuditLog` and call `verify()` to prove the history wasn't altered.

## The hashing contract (cross-language)

```
msg  = `${seq}|${ts}|${event}|${canonicalJson(data)}|${prev}`
hash = base64url-no-pad( HMAC-SHA256(secret, msg) )
genesis.prev = base64url(32 zero bytes)
```

`canonicalJson` = compact, **object keys sorted**, arrays in order. This is the
only thing that must be byte-identical; test it against `spec/vectors`.

## Conformance

```bash
make conformance   # every port reproduces spec/vectors/audit-v1.json canonical output + chain hashes
```

Verified ports: **Node · Python · Go · Rust · Ruby · PHP**.

## What it does NOT do

- **Detection, not prevention.** It proves tampering *happened*; it can't stop a writer with the secret. Keep the secret off the log host (e.g. sign elsewhere, or use an external timestamp / transparency log for strong guarantees).
- Truncating the *tail* isn't detected by `verify` alone — anchor the latest hash externally (e.g. publish it) to detect rollbacks.
- Not a substitute for access control on the log store.

## License

Apache-2.0.
