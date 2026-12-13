//! Argus audit-log — Zig skeleton. Hash-chained per spec/vectors.
const std = @import("std");
pub const GENESIS = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
test "api" { try std.testing.expect(GENESIS.len > 0); }
