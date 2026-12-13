import json, sys
from argus_audit import hash_entry, canonical_json
v = json.load(open(sys.argv[1]))
fails = 0
for c in v["canonical"]:
    if canonical_json(c["input"]) != c["expect"]:
        print(f"  FAIL canonical {c['input']}"); fails += 1
for e in v["chain"]:
    h = hash_entry(v["secret"], e["seq"], e["ts"], e["event"], e["data"], e["prev"])
    if h != e["hash"]:
        print(f"  FAIL chain seq {e['seq']}"); fails += 1
print("AUDIT-LOG (python): all matched" if fails == 0 else f"AUDIT-LOG (python): {fails} failures")
sys.exit(0 if fails == 0 else 1)
