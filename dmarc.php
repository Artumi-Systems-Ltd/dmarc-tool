<?php
// dmarc.php - fetch DMARC aggregate reports over IMAP, store them in sqlite,
// alert on anything new or failing, and print a summary.
//
// Usage: php dmarc.php [--retry-failed] [--dry-run] [--days=N] [--help]
//
// Exit codes: 0 = ok, no alerts; 2 = alerts raised; 1 = error.

$opts = getopt('', ['retry-failed', 'dry-run', 'days:', 'help']);
if (isset($opts['help'])) {
    echo <<<TXT
    Usage: php dmarc.php [options]

      --retry-failed  Also reprocess emails sitting in the failed folder. Any
                      that now parse are moved to the processed folder.
      --dry-run       Open mailboxes read-only, move nothing, and write only to
                      a throwaway copy of the database. Alerts and the summary
                      still print.
      --days=N        Summary window in days (default 30).

    Exit codes: 0 = no alerts, 2 = alerts raised, 1 = error.

    TXT;
    exit(0);
}
$retryFailed = isset($opts['retry-failed']);
$dryRun = isset($opts['dry-run']);
$days = isset($opts['days']) ? max(1, (int) $opts['days']) : 30;

$config = require __DIR__ . '/config.php';
$server = '{' . $config['imap_host'] . ':993/imap/ssl}';

// ---------------------------------------------------------------- database

$dbFile = $config['sqlite_db'];
if ($dryRun) {
    // Work on a throwaway copy so neither the data nor the schema changes.
    $copy = tempnam(sys_get_temp_dir(), 'dmarc_dry');
    if (file_exists($dbFile)) {
        copy($dbFile, $copy);
    }
    register_shutdown_function(fn () => @unlink($copy));
    $dbFile = $copy;
}
$db = new PDO('sqlite:' . $dbFile);
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
migrate($db);

function migrate(PDO $db): void
{
    $db->exec("CREATE TABLE IF NOT EXISTS dmarc_reports (
        id INTEGER PRIMARY KEY,
        report_org_name TEXT,
        domain TEXT,
        envelope_to TEXT,
        envelope_from TEXT,
        source_ip TEXT,
        count INTEGER,
        date TEXT
    )");
    // Columns added after the first version. Old rows have NULL in these.
    $have = array_column($db->query("PRAGMA table_info(dmarc_reports)")->fetchAll(PDO::FETCH_ASSOC), 'name');
    foreach ([
        'report_id' => 'TEXT',
        'disposition' => 'TEXT',  // policy_evaluated: none/quarantine/reject
        'dkim' => 'TEXT',         // policy_evaluated dkim (aligned): pass/fail
        'spf' => 'TEXT',          // policy_evaluated spf (aligned): pass/fail
        'dkim_auth' => 'TEXT',    // raw auth_results, e.g. "artumi.com=pass; mtasv.net=pass"
        'spf_auth' => 'TEXT',
    ] as $col => $type) {
        if (!in_array($col, $have, true)) {
            $db->exec("ALTER TABLE dmarc_reports ADD COLUMN $col $type");
        }
    }
    // One row per report received, so the same report is never stored twice.
    $db->exec("CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY,
        org_name TEXT NOT NULL,
        report_id TEXT NOT NULL,
        domain TEXT,
        policy TEXT,
        date_begin INTEGER,
        date_end INTEGER,
        processed_at TEXT,
        UNIQUE (org_name, report_id)
    )");
    $db->exec("CREATE INDEX IF NOT EXISTS idx_dmarc_reports_domain_ip ON dmarc_reports (domain, source_ip)");
}

// ------------------------------------------------------- attachment parsing

/** Walk the MIME tree, returning every part that could hold a report. */
function candidateParts(object $part, string $section = ''): array
{
    if (!empty($part->parts)) {
        $out = [];
        foreach ($part->parts as $i => $child) {
            $out = array_merge($out, candidateParts($child, ($section === '' ? '' : "$section.") . ($i + 1)));
        }
        return $out;
    }
    // A single-part message (e.g. Mimecast's bare application/gzip) is section 1.
    $section = $section === '' ? '1' : $section;

    $filename = '';
    foreach (['dparameters', 'parameters'] as $prop) {
        if (!empty($part->$prop) && is_array($part->$prop)) {
            foreach ($part->$prop as $p) {
                if (in_array(strtolower($p->attribute), ['filename', 'name'], true)) {
                    $filename = $p->value;
                    break 2;
                }
            }
        }
    }
    $subtype = strtolower($part->subtype ?? '');
    $isApp = $part->type === TYPEAPPLICATION;
    $isXmlText = $part->type === TYPETEXT && $subtype === 'xml';
    $looksLikeReport = preg_match('/\.(xml|gz|gzip|zip)$/i', $filename);

    // Disposition is deliberately ignored: Fastmail sends reports "inline".
    if ($isApp || $isXmlText || $looksLikeReport) {
        return [['section' => $section, 'encoding' => $part->encoding, 'filename' => $filename]];
    }
    return [];
}

function decodeBody(string $body, int $encoding): string
{
    return match ($encoding) {
        ENCBASE64 => base64_decode($body),
        ENCQUOTEDPRINTABLE => quoted_printable_decode($body),
        default => $body,
    };
}

/** Turn an attachment into report XML. Throws with a reason on failure. */
function extractXml(string $data): string
{
    if (str_starts_with($data, "PK")) {
        $tmp = tempnam(sys_get_temp_dir(), 'dmarc_zip');
        try {
            file_put_contents($tmp, $data);
            $zip = new ZipArchive();
            if ($zip->open($tmp) !== true) {
                throw new RuntimeException('corrupt zip');
            }
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $name = $zip->getNameIndex($i);
                if (preg_match('/\.(xml|gz)$/i', $name)) {
                    $inner = $zip->getFromIndex($i);
                    $zip->close();
                    return extractXml($inner);
                }
            }
            $zip->close();
            throw new RuntimeException('zip has no .xml file');
        } finally {
            @unlink($tmp);
        }
    }
    if (str_starts_with($data, "\x1f\x8b")) {
        $xml = @gzdecode($data);
        if ($xml === false) {
            throw new RuntimeException('corrupt gzip');
        }
        return $xml;
    }
    return $data;
}

/** Parse report XML into [meta, records]. Throws with a reason on failure. */
function parseReport(string $xmlData): array
{
    if (!str_contains($xmlData, '<feedback')) {
        throw new RuntimeException('not a DMARC report (no <feedback>)');
    }
    libxml_use_internal_errors(true);
    $xml = simplexml_load_string($xmlData);
    if ($xml === false) {
        $err = libxml_get_errors()[0]->message ?? 'unknown';
        libxml_clear_errors();
        throw new RuntimeException('XML parse error: ' . trim($err));
    }
    $meta = [
        'org_name' => trim((string) $xml->report_metadata->org_name),
        'report_id' => trim((string) $xml->report_metadata->report_id),
        'domain' => trim((string) $xml->policy_published->domain),
        'policy' => trim((string) $xml->policy_published->p),
        'begin' => (int) $xml->report_metadata->date_range->begin,
        'end' => (int) $xml->report_metadata->date_range->end,
    ];
    $records = [];
    foreach ($xml->record as $r) {
        $dkimAuth = [];
        foreach ($r->auth_results->dkim ?? [] as $d) {
            $dkimAuth[] = trim((string) $d->domain) . '=' . trim((string) $d->result);
        }
        $spfAuth = [];
        foreach ($r->auth_results->spf ?? [] as $s) {
            $spfAuth[] = trim((string) $s->domain) . '=' . trim((string) $s->result);
        }
        $records[] = [
            'domain' => trim((string) $r->identifiers->header_from),
            'envelope_to' => trim((string) $r->identifiers->envelope_to),
            'envelope_from' => trim((string) $r->identifiers->envelope_from),
            'source_ip' => trim((string) $r->row->source_ip),
            'count' => (int) $r->row->count,
            'disposition' => trim((string) $r->row->policy_evaluated->disposition),
            'dkim' => trim((string) $r->row->policy_evaluated->dkim),
            'spf' => trim((string) $r->row->policy_evaluated->spf),
            'dkim_auth' => implode('; ', $dkimAuth),
            'spf_auth' => implode('; ', $spfAuth),
        ];
    }
    return [$meta, $records];
}

/**
 * Store a report. Returns 'stored', or 'duplicate' if we already have it.
 * $newIds collects the dmarc_reports ids inserted, for alerting.
 */
function storeReport(PDO $db, array $meta, array $records, array &$newIds): string
{
    $exists = $db->prepare("SELECT 1 FROM reports WHERE org_name = ? AND report_id = ?");
    $exists->execute([$meta['org_name'], $meta['report_id']]);
    if ($exists->fetchColumn()) {
        return 'duplicate';
    }
    $db->prepare("INSERT INTO reports (org_name, report_id, domain, policy, date_begin, date_end, processed_at)
                  VALUES (?, ?, ?, ?, ?, ?, ?)")
        ->execute([$meta['org_name'], $meta['report_id'], $meta['domain'], $meta['policy'],
                   $meta['begin'], $meta['end'], date('c')]);

    $ins = $db->prepare("INSERT INTO dmarc_reports
        (report_org_name, report_id, domain, envelope_to, envelope_from, source_ip, count, date,
         disposition, dkim, spf, dkim_auth, spf_auth)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    $date = date('Y-m-d', $meta['end'] ?: time());
    foreach ($records as $r) {
        $ins->execute([$meta['org_name'], $meta['report_id'], $r['domain'], $r['envelope_to'],
                       $r['envelope_from'], $r['source_ip'], $r['count'], $date,
                       $r['disposition'], $r['dkim'], $r['spf'], $r['dkim_auth'], $r['spf_auth']]);
        $newIds[] = (int) $db->lastInsertId();
    }
    return 'stored';
}

// --------------------------------------------------------- mailbox handling

function ensureMailbox($imap, string $server, string $folder): void
{
    $list = imap_list($imap, $server, $folder) ?: [];
    if (!in_array($server . $folder, $list, true)) {
        if (imap_createmailbox($imap, $server . $folder)) {
            echo "Created folder: $folder\n";
        } else {
            throw new RuntimeException("Failed to create folder $folder: " . imap_last_error());
        }
    }
}

/**
 * Process every message in $folder. Successes move to the processed folder,
 * failures to the failed folder (unless already there). Returns a list of
 * failures as [subject, reason].
 */
function processFolder(string $folder, array $config, string $server, PDO $db, bool $dryRun, array &$newIds, array &$stats): array
{
    $imap = imap_open($server . $folder, $config['imap_user'], $config['imap_pass'], $dryRun ? OP_READONLY : 0);
    if (!$imap) {
        throw new RuntimeException("Could not open $folder: " . imap_last_error());
    }
    $failures = [];
    $uids = imap_search($imap, 'ALL', SE_UID) ?: [];
    echo "$folder: " . count($uids) . " message(s) ";

    foreach ($uids as $uid) {
        $header = imap_headerinfo($imap, imap_msgno($imap, $uid));
        $subject = isset($header->subject) ? imap_utf8($header->subject) : '(no subject)';
        $structure = imap_fetchstructure($imap, $uid, FT_UID);
        $outcome = null;
        $reasons = [];

        foreach (candidateParts($structure) as $part) {
            try {
                $body = imap_fetchbody($imap, $uid, $part['section'], FT_UID | FT_PEEK);
                [$meta, $records] = parseReport(extractXml(decodeBody($body, $part['encoding'])));
                $db->beginTransaction();
                $result = storeReport($db, $meta, $records, $newIds);
                $db->commit();
                $outcome = $outcome === 'stored' ? 'stored' : $result;
            } catch (Throwable $e) {
                if ($db->inTransaction()) {
                    $db->rollBack();
                }
                $reasons[] = ($part['filename'] ?: "part {$part['section']}") . ': ' . $e->getMessage();
            }
        }

        if ($outcome !== null) {
            $stats[$outcome]++;
            echo $outcome === 'stored' ? '+' : '=';
            if (!$dryRun) {
                imap_mail_move($imap, (string) $uid, $config['processed_folder'], CP_UID);
            }
        } else {
            $stats['failed']++;
            echo '-';
            $failures[] = [$subject, $reasons ? implode('; ', $reasons) : 'no report attachment found'];
            if (!$dryRun && $folder !== $config['failed_folder']) {
                imap_mail_move($imap, (string) $uid, $config['failed_folder'], CP_UID);
            }
        }
    }
    echo "\n";
    if (!$dryRun) {
        imap_expunge($imap);
    }
    imap_close($imap);
    return $failures;
}

// --------------------------------------------------------------------- run

$imap = imap_open($server . 'INBOX', $config['imap_user'], $config['imap_pass'], OP_HALFOPEN);
if (!$imap) {
    fwrite(STDERR, 'Could not connect: ' . imap_last_error() . "\n");
    exit(1);
}
if (!$dryRun) {
    foreach (['source_folder', 'processed_folder', 'failed_folder'] as $f) {
        ensureMailbox($imap, $server, $config[$f]);
    }
}

// Remember each domain's last published policy before we add anything.
$prevPolicy = $db->query("SELECT domain, policy FROM reports r1
    WHERE policy <> '' AND date_end = (SELECT MAX(date_end) FROM reports r2 WHERE r2.domain = r1.domain AND policy <> '')")
    ->fetchAll(PDO::FETCH_KEY_PAIR);

if ($dryRun) {
    echo "DRY RUN: nothing will be moved, and the database changes go to a throwaway copy.\n";
}

$newIds = [];
$stats = ['stored' => 0, 'duplicate' => 0, 'failed' => 0];
$failures = [];
echo "Processing emailed reports (+ stored, = already had it, - failed):\n";
try {
    $failures = processFolder($config['source_folder'], $config, $server, $db, $dryRun, $newIds, $stats);
    if ($retryFailed) {
        $failures = array_merge($failures, processFolder($config['failed_folder'], $config, $server, $db, $dryRun, $newIds, $stats));
    }
} catch (Throwable $e) {
    fwrite(STDERR, $e->getMessage() . "\n");
    exit(1);
}
printf("Stored %d, duplicates %d, failed %d.\n", $stats['stored'], $stats['duplicate'], $stats['failed']);

// ------------------------------------------------------------------ alerts

$alerts = [];
foreach ($failures as [$subject, $reason]) {
    $alerts[] = "UNPARSEABLE  $subject\n               $reason";
}

if ($newIds) {
    $ids = implode(',', $newIds);
    $minId = min($newIds);

    // Records where DMARC failed: neither aligned DKIM nor aligned SPF passed.
    $rows = $db->query("SELECT domain, source_ip, SUM(count) n, GROUP_CONCAT(DISTINCT report_org_name) orgs,
            MAX(disposition) disposition, MAX(dkim_auth) dkim_auth, MAX(spf_auth) spf_auth
        FROM dmarc_reports WHERE id IN ($ids) AND dkim <> 'pass' AND spf <> 'pass'
        GROUP BY domain, source_ip ORDER BY domain, n DESC")->fetchAll(PDO::FETCH_ASSOC);
    foreach ($rows as $r) {
        $alerts[] = sprintf("DMARC FAIL   %s from %s (%s) x%d, disposition=%s, reported by %s\n               dkim: %s | spf: %s",
            $r['domain'], $r['source_ip'], reverseDns($r['source_ip']), $r['n'], $r['disposition'] ?: '?',
            $r['orgs'], $r['dkim_auth'] ?: 'none', $r['spf_auth'] ?: 'none');
    }

    // Source IPs never seen sending as this domain before this run.
    $rows = $db->query("SELECT n.domain, n.source_ip, SUM(n.count) n,
            SUM(CASE WHEN n.dkim = 'pass' OR n.spf = 'pass' THEN n.count ELSE 0 END) passed
        FROM dmarc_reports n WHERE n.id IN ($ids)
          AND NOT EXISTS (SELECT 1 FROM dmarc_reports o WHERE o.id < $minId AND o.domain = n.domain AND o.source_ip = n.source_ip)
        GROUP BY n.domain, n.source_ip ORDER BY n.domain")->fetchAll(PDO::FETCH_ASSOC);
    foreach ($rows as $r) {
        $alerts[] = sprintf("NEW SENDER   %s from %s (%s) x%d, %d passed DMARC",
            $r['domain'], $r['source_ip'], reverseDns($r['source_ip']), $r['n'], $r['passed']);
    }

    // Published policy changed since the last report we had for the domain.
    $rows = $db->query("SELECT domain, policy, MAX(date_end) FROM reports
        WHERE policy <> '' AND processed_at IS NOT NULL
          AND report_id IN (SELECT report_id FROM dmarc_reports WHERE id IN ($ids))
        GROUP BY domain")->fetchAll(PDO::FETCH_ASSOC);
    foreach ($rows as $r) {
        if (isset($prevPolicy[$r['domain']]) && $prevPolicy[$r['domain']] !== $r['policy']) {
            $alerts[] = "POLICY       {$r['domain']} p={$prevPolicy[$r['domain']]} -> p={$r['policy']}";
        }
    }
}

function reverseDns(string $ip): string
{
    $host = @gethostbyaddr($ip);
    return ($host && $host !== $ip) ? $host : 'no rDNS';
}

if ($alerts) {
    echo "\nALERTS:\n";
    foreach ($alerts as $a) {
        echo "  $a\n";
    }
}

// ----------------------------------------------------------------- summary

$since = date('Y-m-d', strtotime("-$days days"));
$stmt = $db->prepare("SELECT domain, SUM(count) total,
        SUM(CASE WHEN dkim = 'pass' OR spf = 'pass' THEN count ELSE 0 END) passed,
        SUM(CASE WHEN dkim IS NOT NULL AND dkim <> 'pass' AND spf <> 'pass' THEN count ELSE 0 END) failed,
        COUNT(DISTINCT source_ip) ips
    FROM dmarc_reports WHERE date >= ? GROUP BY domain ORDER BY total DESC");
$stmt->execute([$since]);
echo "\nDMARC summary for the last $days days:\n";
printf("  %-28s %8s %8s %8s %6s\n", 'Domain', 'Messages', 'Pass', 'Fail', 'IPs');
foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
    printf("  %-28s %8d %8d %8d %6d\n", $row['domain'], $row['total'], $row['passed'], $row['failed'], $row['ips']);
}
echo "  (Pass/Fail only count reports stored since pass/fail tracking was added.)\n";

if (!$retryFailed) {
    $status = imap_status($imap, $server . $config['failed_folder'], SA_MESSAGES);
    if ($status && $status->messages > 0) {
        echo "\n{$status->messages} email(s) in {$config['failed_folder']}. Run with --retry-failed to reprocess them.\n";
    }
}
imap_close($imap);

exit($alerts ? 2 : 0);
