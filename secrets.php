<?php

// secrets.php
//
// load_secret($path) returns the contents of a secret file, trimmed. The file
// may be plain text or sops-encrypted; which one is detected from the file
// itself, so config.php doesn't have to say. Same approach as
// laravel-atomic-deployment's lib/common.sh (ART7861).
//
// Encrypted files are decrypted in memory with `sops decrypt`; the plain text
// is never written to disk.

function secret_fail(string $message): never
{
    fwrite(STDERR, $message . PHP_EOL);
    exit(1);
}

// sops leaves an encrypted MAC in every file it writes, whatever the format:
// dotenv (sops_mac=ENC[...]), JSON/binary ("mac": "ENC[...]") or YAML (mac: ENC[...]).
function is_sops_content(string $content): bool
{
    return (bool) preg_match('/^sops_mac=ENC\[|"mac": *"ENC\[|^\s*mac: *ENC\[/m', $content);
}

// Refuse to use a secret that someone outside the team can decrypt. Every age
// recipient the file is encrypted for must be listed in the .sops.yaml of the
// git repo it lives in.
function check_sops_recipients(string $path, string $content): void
{
    $dir = dirname(realpath($path) ?: $path);
    $repo = trim((string) shell_exec('git -C ' . escapeshellarg($dir) . ' rev-parse --show-toplevel 2>/dev/null'));
    if ($repo === '') {
        secret_fail("$path is sops-encrypted but not inside a git repo, so there is no .sops.yaml to check its recipients against.");
    }
    $config = "$repo/.sops.yaml";
    if (!is_file($config)) {
        secret_fail("No .sops.yaml in $repo to check the recipients of $path against.");
    }
    $rules = (string) file_get_contents($config);

    // Matches dotenv (..._recipient=age1...), JSON ("recipient": "age1...") and YAML (recipient: age1...).
    preg_match_all('/recipient"?\s*[:=]\s*"?(age1[0-9a-z]+)/', $content, $m);
    $recipients = array_unique($m[1]);
    if (!$recipients) {
        secret_fail("$path has no age recipients. Is it really a sops file?");
    }
    $unknown = array_filter($recipients, fn ($r) => !str_contains($rules, $r));
    if ($unknown) {
        secret_fail("$path can be decrypted by key(s) not listed in $config:\n    "
            . implode("\n    ", $unknown)
            . "\nFind out who added them before using it. If they are stale, remove them with 'sops updatekeys'.");
    }
}

function sops_decrypt(string $path): string
{
    $proc = proc_open(['sops', 'decrypt', $path], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) {
        secret_fail("$path is sops-encrypted, but sops could not be run. Is it installed?");
    }
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $status = proc_close($proc);
    if ($status === 127) {
        secret_fail("$path is sops-encrypted, but sops is not installed.");
    }
    if ($status !== 0) {
        secret_fail("Could not decrypt $path. Is your age key in ~/.config/sops/age/keys.txt, and are you on its recipient list?\n" . trim($err));
    }
    return $out;
}

function load_secret(string $path): string
{
    $content = @file_get_contents($path);
    if ($content === false) {
        secret_fail("Could not read secret file $path. Is the vault mounted?");
    }

    if (is_sops_content($content)) {
        check_sops_recipients($path, $content);
        $content = sops_decrypt($path);
        if (is_sops_content($content)) {
            secret_fail("Decrypted $path still has sops metadata. Refusing.");
        }
    }

    $secret = trim($content);
    if ($secret === '') {
        secret_fail("Secret file $path is empty.");
    }
    return $secret;
}
