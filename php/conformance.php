<?php
declare(strict_types=1);
require __DIR__ . '/argus_audit.php';
use ArgusAudit\Log;
$v = json_decode(file_get_contents($argv[1]), true);
$fails = 0;
foreach ($v['canonical'] as $c) {
    if (Log::canonicalJson($c['input']) !== $c['expect']) { echo "  FAIL canonical\n"; $fails++; }
}
foreach ($v['chain'] as $e) {
    if (Log::hashEntry($v['secret'], $e['seq'], $e['ts'], $e['event'], $e['data'], $e['prev']) !== $e['hash']) {
        echo "  FAIL chain {$e['seq']}\n"; $fails++;
    }
}
echo $fails === 0 ? "AUDIT-LOG (php): all matched\n" : "AUDIT-LOG (php): failures\n";
exit($fails === 0 ? 0 : 1);
