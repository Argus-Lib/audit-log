# frozen_string_literal: true
require "openssl"
require "json"
module ArgusAudit
  GENESIS = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  module_function

  def canonical_json(v)
    case v
    when Hash
      "{" + v.keys.sort.map { |k| "#{JSON.generate(k)}:#{canonical_json(v[k])}" }.join(",") + "}"
    when Array
      "[" + v.map { |x| canonical_json(x) }.join(",") + "]"
    else
      JSON.generate(v)
    end
  end

  def hash_entry(secret, seq, ts, event, data, prev)
    msg = "#{seq}|#{ts}|#{event}|#{canonical_json(data)}|#{prev}"
    [OpenSSL::HMAC.digest("SHA256", secret, msg)].pack("m0").tr("+/", "-_").delete("=")
  end
end
