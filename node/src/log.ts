import { createHmac } from "node:crypto";

export interface AuditEntry {
  seq: number;
  ts: number;
  event: string;
  data: unknown;
  /** Hash of the previous entry (genesis = 32 zero bytes b64). */
  prev: string;
  /** hmac(secret, seq|ts|event|json(data)|prev). */
  hash: string;
}

const GENESIS = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 32 zero bytes, base64url

/**
 * Canonical message that gets hashed. Every language MUST hash exactly this:
 *
 *   `${seq}|${ts}|${event}|${JSON.stringify(data)}|${prev}`
 *
 * using HMAC-SHA256 with the log secret, base64url-no-pad. JSON of `data` must be
 * compact and key-sorted (canonical JSON) so ports agree.
 */
export function canonicalMessage(e: Omit<AuditEntry, "hash">): string {
  return `${e.seq}|${e.ts}|${e.event}|${canonicalJson(e.data)}|${e.prev}`;
}

export function hashEntry(secret: string, e: Omit<AuditEntry, "hash">): string {
  return createHmac("sha256", secret).update(canonicalMessage(e)).digest("base64url");
}

/** Deterministic JSON: object keys sorted, no spaces. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

/**
 * Append-only, hash-chained audit log. `append` links each entry to the previous
 * one; `verify` recomputes the chain and detects any tampering or reordering.
 */
export class AuditLog {
  readonly entries: AuditEntry[] = [];
  constructor(private secret: string) {}

  append(event: string, data: unknown, ts = Math.floor(Date.now() / 1000)): AuditEntry {
    const prevEntry = this.entries[this.entries.length - 1];
    const partial: Omit<AuditEntry, "hash"> = {
      seq: this.entries.length,
      ts,
      event,
      data,
      prev: prevEntry ? prevEntry.hash : GENESIS,
    };
    const hash = hashEntry(this.secret, partial);
    const entry: AuditEntry = { ...partial, hash };
    this.entries.push(entry);
    return entry;
  }

  /** Recompute the whole chain; returns index of first bad entry or -1. */
  verify(): number {
    let prev = GENESIS;
    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i] as AuditEntry;
      if (e.seq !== i || e.prev !== prev) return i;
      const expected = hashEntry(this.secret, { seq: e.seq, ts: e.ts, event: e.event, data: e.data, prev: e.prev });
      if (e.hash !== expected) return i;
      prev = e.hash;
    }
    return -1;
  }

  get valid(): boolean {
    return this.verify() === -1;
  }
}

export { GENESIS };
