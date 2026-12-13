import { describe, expect, it } from "vitest";
import { AuditLog, canonicalJson, hashEntry, GENESIS } from "../src/log.js";

const SECRET = "audit-secret";

describe("audit log", () => {
  it("chains entries and verifies", () => {
    const log = new AuditLog(SECRET);
    log.append("login", { user: "alice", ip: "1.2.3.4" });
    log.append("logout", { user: "alice" });
    log.append("delete", { user: "bob", target: "x" });
    expect(log.entries.length).toBe(3);
    expect(log.entries[0]!.prev).toBe(GENESIS);
    expect(log.entries[1]!.prev).toBe(log.entries[0]!.hash);
    expect(log.valid).toBe(true);
  });

  it("detects tampering with an entry", () => {
    const log = new AuditLog(SECRET);
    log.append("login", { user: "alice" });
    log.append("logout", { user: "alice" });
    (log.entries[0] as { data: unknown }).data = { user: "mallory" };
    expect(log.verify()).toBe(0);
    expect(log.valid).toBe(false);
  });

  it("detects reordering", () => {
    const log = new AuditLog(SECRET);
    log.append("a", {});
    log.append("b", {});
    [log.entries[0], log.entries[1]] = [log.entries[1]!, log.entries[0]!];
    expect(log.valid).toBe(false);
  });

  it("canonical JSON sorts keys", () => {
    expect(canonicalJson({ b: 2, a: 1 })).toBe('{"a":1,"b":2}');
    expect(canonicalJson({ z: { y: 1, x: 2 } })).toBe('{"z":{"x":2,"y":1}}');
  });
});
