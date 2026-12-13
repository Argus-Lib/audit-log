# frozen_string_literal: true
require "json"
require_relative "argus_audit"
v = JSON.parse(File.read(ARGV[0]))
fails = 0
v["canonical"].each do |c|
  got = ArgusAudit.canonical_json(c["input"])
  (puts "  FAIL canonical #{c['input']}"; fails += 1) if got != c["expect"]
end
v["chain"].each do |e|
  got = ArgusAudit.hash_entry(v["secret"], e["seq"], e["ts"], e["event"], e["data"], e["prev"])
  (puts "  FAIL chain #{e['seq']}"; fails += 1) if got != e["hash"]
end
puts fails.zero? ? "AUDIT-LOG (ruby): all matched" : "AUDIT-LOG (ruby): #{fails} failures"
exit(fails.zero? ? 0 : 1)
