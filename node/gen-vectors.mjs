import { hashEntry, canonicalJson, GENESIS } from "./dist/index.js";
import { writeFileSync } from "node:fs";
const secret = "audit-secret-0123456789";
// A small chain: entry N's prev = entry N-1's hash.
const events = [
  { event: "login", data: { user: "alice", ip: "1.2.3.4" } },
  { event: "logout", data: { user: "alice" } },
  { event: "delete", data: { target: "x", by: "bob" } },
];
const chain = [];
let prev = GENESIS;
events.forEach((e, seq) => {
  const ts = 1700000000 + seq;
  const hash = hashEntry(secret, { seq, ts, event: e.event, data: e.data, prev });
  chain.push({ seq, ts, event: e.event, data: e.data, prev, hash });
  prev = hash;
});
// canonical JSON vectors
const canon = [
  { input: { b: 2, a: 1 }, expect: '{"a":1,"b":2}' },
  { input: { z: { y: 1, x: 2 } }, expect: '{"z":{"x":2,"y":1}}' },
  { input: [3, { b: 1, a: 2 }], expect: '[3,{"a":2,"b":1}]' },
];
writeFileSync("../spec/vectors/audit-v1.json", JSON.stringify({
  $comment: "hashEntry = base64url-no-pad(HMAC-SHA256(secret, `${seq}|${ts}|${event}|${canonicalJson(data)}|${prev}`)). GENESIS = 32 zero bytes b64url.",
  secret, genesis: GENESIS, chain, canonical: canon,
}, null, 2) + "\n");
console.log("audit vectors: chain", chain.length, "canonical", canon.length);
console.log("first hash:", chain[0].hash);
