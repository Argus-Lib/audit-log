use argus_audit_log::{canonical_json, hash_entry};
use serde_json::Value;
#[test]
fn vectors() {
    let raw = std::fs::read_to_string("../spec/vectors/audit-v1.json").unwrap();
    let v: Value = serde_json::from_str(&raw).unwrap();
    for c in v["canonical"].as_array().unwrap() {
        assert_eq!(canonical_json(&c["input"]), c["expect"].as_str().unwrap(), "canonical {}", c["input"]);
    }
    let secret = v["secret"].as_str().unwrap();
    for e in v["chain"].as_array().unwrap() {
        let h = hash_entry(secret, e["seq"].as_i64().unwrap(), e["ts"].as_i64().unwrap(),
            e["event"].as_str().unwrap(), &e["data"], e["prev"].as_str().unwrap());
        assert_eq!(h, e["hash"].as_str().unwrap(), "chain seq {}", e["seq"]);
    }
}
