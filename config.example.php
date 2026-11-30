<?php
// config.php
require_once __DIR__ . '/secrets.php';

return [
    'imap_host' => 'imap.example.com',
    'imap_user' => 'your-email@example.com',
    // Either a literal password, or load_secret('/path/to/file'), which reads
    // a plain-text or sops-encrypted file (auto-detected).
    'imap_pass' => load_secret('/path/to/secrets/your-email@example.com.txt'),
    'sqlite_db' => 'dmarc_reports.db',
    'source_folder' => 'INBOX.dmarc-reports',
    'processed_folder' => 'INBOX.processed-dmarc-reports',
    'failed_folder' => 'INBOX.failed-dmarc-reports',
];
