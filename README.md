# dmarc.php

This tool

- Connects to your email via IMAP
- Processes the contents of a folder to check for DMARC report
  attachments. Processed reports get moved to one folder, and
  unprocessed to another.
- Processes those attachments into an sqlite file
- Prints out summary information about what it's found.

For my purposes this is basically how many emails have been seen for
each of the sending domains over the period. If this doesn't go
too high then our domains are not being used for spam.

## Usage

Setup a config.php to access the emails, and set up dmarc to send
emails to that same address, and setup your email client to move dmarc
emails to that folder.

Then run dmarc.php every once in a while and look at the output.

```
php dmarc.php                 # process new reports, alert, summarise
php dmarc.php --retry-failed  # also reprocess the failed folder
php dmarc.php --dry-run       # read-only: nothing moved, DB changes thrown away
php dmarc.php --days=7        # summary window (default 30)
```

Each run prints `+` for a stored report, `=` for one already stored (senders
often deliver the same report more than once), and `-` for an email that
couldn't be parsed.

### Alerts

After processing, an `ALERTS:` section lists:

- `DMARC FAIL`: mail claiming to be from your domain where neither aligned
  DKIM nor aligned SPF passed, with the IP, its reverse DNS and the raw
  auth results.
- `NEW SENDER`: an IP never seen before sending as that domain. Expect this
  when you add a new mail service; otherwise look into it.
- `POLICY`: the published `p=` policy for a domain changed.
- `UNPARSEABLE`: an email that went to the failed folder, and why.

The exit code is `2` when there are alerts, `0` when there are none and `1` on
error, so a cron job or wrapper script can email you only when something needs
attention.

If the failed folder has emails in it, the run says so. Fix the cause, then
use `--retry-failed`.

### The IMAP password

`config.example.php` reads the password with `load_secret()` (in
`secrets.php`). The file can be plain text or **sops-encrypted**. Which one it
is gets detected from the file itself. If it's encrypted:

- `sops` must be installed, and your age key must be in
  `~/.config/sops/age/keys.txt`
- the file must be in a git repo whose `.sops.yaml` lists every age key the
  file is encrypted for. If any key isn't listed, the tool refuses to run.

The decrypted password is only held in memory. It's never written to disk.

## Data

- `reports`: one row per report received, unique on (org, report id). This is
  what stops duplicate deliveries being counted twice.
- `dmarc_reports`: one row per record, including policy-evaluated
  `dkim`/`spf`/`disposition` and the raw auth results. Rows stored before
  these columns were added have NULLs there and no report id, and may include
  duplicate deliveries.


