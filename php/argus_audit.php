<?php
declare(strict_types=1);
namespace ArgusAudit;
final class Log {
    public const GENESIS = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
    public static function canonicalJson($v): string {
        if (is_array($v)) {
            if (array_is_list($v)) {
                return '[' . implode(',', array_map([self::class, 'canonicalJson'], $v)) . ']';
            }
            $keys = array_keys($v);
            sort($keys, SORT_STRING);
            $parts = [];
            foreach ($keys as $k) { $parts[] = json_encode((string)$k) . ':' . self::canonicalJson($v[$k]); }
            return '{' . implode(',', $parts) . '}';
        }
        return json_encode($v);
    }
    public static function hashEntry(string $secret, int $seq, int $ts, string $event, $data, string $prev): string {
        $msg = "$seq|$ts|$event|" . self::canonicalJson($data) . "|$prev";
        return rtrim(strtr(base64_encode(hash_hmac('sha256', $msg, $secret, true)), '+/', '-_'), '=');
    }
}
