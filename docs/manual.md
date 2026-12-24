# Attesta operator manual

[Quickstart](../README.md) · [Installation and upgrades](operations.md)

## Required action for older installations

A former development evidence signing key and SQLite database were included in earlier Git
commits. Those commits remain accessible. Treat data from them as disclosed. The known signer
is revoked by public fingerprint, including for YARA bundles. Do not copy a key or database
out of repository history to start an installation.

Run `attesta doctor --json` in the installation's normal state directory. Affected installations
must stop API, collector and scheduled writers and take a protected database backup first.
Only if the configured evidence key is the revoked one, run `attesta rotate-exposed`.
For Compose, stop the API, keep PostgreSQL available and use
`docker compose run --rm api attesta rotate-exposed`. Then run the doctor check again, save
the new public fingerprint independently and back up the new identity and matching database.
Restrict state and backup access to the service account, including Windows filesystem ACLs.

Rotation refuses unrelated keys. It moves former records into the forensic-only
`revoked_evidence` table and creates a new ledger with a replacement event. Historical
signatures are untrusted. Reassess hosts and re-establish baselines, approvals and recovery
sets from independently trusted files. Do not rely on evidence or exports from the old key.
If interrupted after database commit but before the key rename, keep the pending key file
and rerun the command. If the pending key and database do not match, stop and recover from
a consistent backup. Do not erase a pending key. Revoke any other credentials exposed by a
previous deployment separately.

## Local access

No third-party API keys are required for the local demo, installed rules, ledger or dashboard.
Use the same-origin dashboard proxy. Sign in as **admin** with the generated local password.
After startup, read it privately with `docker compose exec api cat /data/admin.key`
or `cat .attesta_admin.key` from the local API working directory (PowerShell `Get-Content .attesta_admin.key`).
Keep both ports on loopback. Use an SSH tunnel for remote access. HTTP Basic credentials require a protected connection.

**Before upgrading an existing deployment**, back up the database and original signing key together.
New Compose installations generate a PostgreSQL password in the credentials volume.
Back up that volume too. For existing PostgreSQL volumes, provision the current database password
in the credentials volume at `/credentials/postgres` before upgrading. PostgreSQL initialization
does not reset an existing database password.
For an old Compose container preserve `/app/.attesta_ed25519.key` before recreation and restore it
at `/data/signing.key` in the identity volume before using the API. Never discard the identity volume.
For local installs keep the original working directory or configure absolute paths using
`ATTESTA_EVIDENCE_KEY_PATH` and `ATTESTA_ADMIN_PASSWORD_FILE`.

For optional push collection, first create the asset. As admin, POST to
`/api/assets/{asset_id}/rotate-token` and give the returned secret only to that host
as `ATTESTA_TOKEN`. Rotation invalidates the previous credential. Use the supplied push script
over a protected connection. It includes a Unix timestamp, which must be within five minutes.
Remote feeds require network access. AI features are optional.

### Local roles

The default admin manages the installation. Two optional roles have separate generated passwords.
Use the CLI from the same directory and configuration as the API. In Compose run
`docker compose exec api attesta --no-banner local-role operator` or replace `operator` with
`auditor`. For a local install omit `docker compose exec api`. Read the indicated file privately.
The username is the role name. Running the command again rotates the password.
Append `--disable` to revoke an optional role. Use `local-role admin` to rotate the admin credential.

| Access | Auditor | Operator | Admin |
| --- | --- | --- | --- |
| Read scan history, findings, verdicts, advisory list, drift alerts and ledger validity | Yes | Yes | Yes |
| List asset and rule inventory, submit or cancel queued offline rechecks | No | Yes | Yes |
| Manage settings, approve rules, run live assessments or remediate | No | No | Yes |

These are installation-wide shared roles. Restrict filesystem access to the service owner.
Use a private browser window when changing roles because browsers cache Basic credentials.
After ten invalid credentials in a minute the API throttles the connecting address.
Requests through the same reverse proxy share this limit. No password is required for basic health checks.

### Scan history and offline rechecks

Open **Scan history** after a completed scan. Select **Findings** to inspect recorded states,
then **Recheck offline** to evaluate the stored facts against the currently approved rule.
An offline recheck cannot tell whether the machine has changed. Its signed result references
the source observations and does not update live verdicts. Incomplete observations remain unknown.

- `GET /api/scans/history` supports `run_id`, `offset` and `limit`.
- `GET /api/findings` supports `asset`, `state`, `run_id`, `offset` and `limit`.
  Each row represents an observation. Repeated observations share an asset/rule finding ID.
- `POST /api/jobs` accepts `{"run_id":"<source scan ID>"}`. Use the returned job ID with
  `GET /api/scans/history?run_id=<job ID>` or `POST /api/jobs/cancel` before processing starts.
- Run a single API worker. Startup requeues interrupted offline rechecks. Failed jobs can be
  resubmitted from the source scan. Existing live assessments still run synchronously.

### Upgrades and recovery

Startup applies numbered, forward-only SQLite or PostgreSQL upgrades under a database lock.
Revision 1 covers legacy columns. Revision 2 adds scan job ownership and failure details.
A newer or discontinuous revision history stops startup. Before upgrading, stop writers,
save a consistent database backup and back up the matching identity and credentials volumes.
To roll back, restore the previous application version together with its database and key backups.
Do not manually edit the revision history.

## Local YARA assessment

### Optional offline hash matching

Use a trusted local text file containing one SHA-256 digest per line. Blank lines and lines beginning
with `#` are ignored. Uppercase and lowercase hex are accepted. Empty lists, invalid entries, links
and lists over 4 MiB are rejected. Keep the list outside the scanned tree.

```sh
attesta malware scan PATH --hashes known-hashes.txt
attesta malware monitor PATH --hashes known-hashes.txt --interval 3600
```

The monitor reads the list at startup. Restart it after replacing the list. Each signed report
records the list fingerprint and unique entry count. A match appears as `Local_SHA256_Match`.
Check list provenance and file context before manually quarantining anything. A digest match
does not establish malicious intent. No file or hash is submitted to a reputation service.

Open **Scan history → Quarantine review** to see the last recorded action per item, ten items
per page. Filter the current page by state, ID or digest. An unconfirmed request can indicate
failure or interruption. Verify local storage and the ledger before acting. The dashboard offers
no remote file operations and omits the original path.

Install the current Python package (or rebuild the image) to include yara-python.
Once installed, these commands use local files, a local database and the evidence signing key.
No API key, account, upload or online reputation service is involved. Run as the least privileged
OS user with access to the intended files. Only scan trusted local filesystem paths.

```bash
attesta --no-banner malware scan /srv/site
attesta --no-banner malware scan /srv/site --rules /opt/attesta/trusted.yar
attesta --no-banner malware history --limit 5
attesta --no-banner malware quarantine SCAN_ID /srv/site/flagged-file
attesta --no-banner malware restore QUARANTINE_ID
```

For a harmless self-test, put only `ATTESTA-YARA-SELF-TEST-01` in a temporary text file
(ASCII, no BOM) and scan that file. The report should show one test match.
Exit 0 means no matches in a completed assessment, 1 means operation error, 2 means matches,
and 3 means incomplete or empty, including when some files matched. Inspect both errors and flags.
The scanner checks the same bytes it hashes with SHA-256. It limits each file to 32 MiB,
each YARA match call to five seconds and traversal to 10,000 entries. Links and vault contents
are excluded and reported. It does not decompress archives or inspect process memory.

The built-in rules cover two test markers plus PHP, Office autorun text, encoded script, ransom notes,
possible mining configuration and fake support page heuristics. A match can be a false
positive, and no match does not establish safety. Add a reviewed local YARA file with
`--rules` to extend coverage. Includes are disabled. Keep rules outside the scan target.
Reports include SHA-256 hashes, paths, rule names and descriptions. Protect the ledger
and allow for its growth. The dashboard shows recent summaries under **Scan history**
when the CLI and API share a database and signing identity.

### Rules, resource limits and review

Run `attesta malware catalog` to see the compiled identifiers, severity, guidance and rules fingerprint.
Use the same optional `--rules FILE` as your scan. The nine starter rules include two self-tests.
The mining and support-page checks use local text indicators. Legitimate mining, documentation
or training pages can match. Review provenance and business context. No third-party rule pack is bundled.

Use `--budget-seconds 120 --max-entries 2000` with scan or monitor to limit work per pass.
The time limit is checked between entries. File reads and an ongoing rule evaluation can exceed
it. Reaching either limit records incomplete coverage. Ctrl+C stops a foreground job.
An interrupted scan may have no completed report.

After confirming a suspected false positive, record a local review. Use a short reason without secrets.

```sh
attesta malware review SCAN_ID PATH --reason "Reviewed training sample" --hours 24
attesta malware review SCAN_ID PATH --reason "Reopen review" --hours 0
```

The second command revokes the review. Reviews last at most 720 hours. They apply to the exact
path, bytes, rule matches, YARA fingerprint and optional hash-list fingerprint. Content changes,
policy changes or expiry require fresh review. Every scan still runs and reports each detection,
including its original exit status. Only repeat protection notifications are excluded.
Review reasons stay in local evidence. Scan history displays the reviewed count at scan time.

### Continuous monitoring and scheduled scans

After upgrading the package, run either command in the foreground. Stop with Ctrl+C.

```bash
attesta --no-banner malware monitor /srv/site --interval 3600
attesta --no-banner malware monitor /srv/site --scheduled-only --interval 86400
```

Both modes scan immediately and repeat after the specified number of seconds from completion.
The default also watches file events recursively, batches changed paths and falls back to full
scans on large batches. Events are advisory and short-lived files can disappear before inspection.
A scheduled scan reconciles the remaining files. The process must stay running.
It never quarantines automatically. Keep the database, vault, keys, output and rule files outside
the watched directory. Each scan writes a signed report, so size storage for the event rate.

An optional [systemd example](../scripts/systemd/attesta-monitor.service) uses an unprivileged
`attesta` service account with read access to `/srv/site`, the CLI at
`/opt/attesta/venv/bin/attesta` and state in `/var/lib/attesta`. Review the paths and set matching
database and evidence settings for the dashboard. The unit discards stdout to avoid duplicating
file reports in logs. Warnings go to the journal. Nothing enables the service automatically.

### Signed local rule updates

Built-ins work without credentials. For an optional self-managed update channel,
use a dedicated Ed25519 publisher PEM key offline and securely distribute only its public PEM.
Keep the publisher private key off monitored hosts and separate from evidence signing.
A publisher can export the next reviewed version with the following POSIX shell command.

```bash
attesta --no-banner malware sign-rules reviewed.yar publisher.key 1 > bundle.json
```

Supply the signed JSON to the local inbox through your own distribution mechanism.
Configure the following environment on the monitoring host. Use a protected directory for
the installed file and a different location for the incoming bundle.

```bash
export ATTESTA_YARA_PUBLIC_KEY=/etc/attesta/publisher.pub
export ATTESTA_YARA_UPDATE_FILE=/srv/rule-inbox/bundle.json
export ATTESTA_YARA_ACTIVE_FILE=/var/lib/attesta/active-yara.json
attesta --no-banner malware update-rules "$ATTESTA_YARA_UPDATE_FILE"
```

Manual installation is optional. Monitor mode checks the inbox at startup and every 30 seconds
between scans. Attesta verifies the signature, requires increasing versions, compiles the new
rules and atomically replaces the installed bundle. Invalid updates leave the last accepted rules
in place. Rechecks use the new rules on the full tree. The installed bundle is verified on load.
Use one updater per active file. Attesta does not fetch public signatures or provide a hosted feed.

## Continuous protection

Run from the same private working directory as the dashboard. Use an account with read access to
the target. Keep the database, vault, hash lists and keys outside that directory. Start with one
cycle before enabling a recurring worker.

```sh
attesta --no-banner protect run /srv/site --once
attesta --no-banner protect run /srv/site --baseline BASELINE_ID --snapshot SNAPSHOT_ID --hardening --service nginx --interval 3600 --budget 300 --quiet-utc 22-6
attesta --no-banner protect summary --days 1
attesta --no-banner protect summary --days 7
attesta --no-banner protect summary --archived
attesta --no-banner protect status
```

Replace IDs with approved records. Omit optional checks that do not apply. The worker scans the
specified directory with local YARA rules and an optional `--hashes FILE`. A baseline checks its
own approved tree. A snapshot triggers a temporary restore and hash verification. Linux hardening
uses the local profile. Repeat `--service` for supported systemd services. The worker never starts,
stops, patches or quarantines anything. Baseline comparison and backup drills are independent
of the scan budget. Verify disk space for temporary restores and regular signed records.

| Environment | Coverage |
| --- | --- |
| Local Windows or Linux CLI | File scans, integrity checks, snapshot drills, local summaries |
| Linux host | Optional local hardening, systemd service health and background unit |
| Container | Mounted files and container namespace only. Systemd may be unavailable |
| Browser | Guided recovery, evidence history and optional local alerts |

Use one worker per installation. It runs immediately and waits 60 to 86,400 seconds between
completed cycles. The default is one hour. `--budget` is the malware scan budget in seconds.
The separate real-time monitors above remain available. A one-time cycle exits 0 for no active
issues, 2 for review, 3 for incomplete coverage and 1 for an operational error.

Quiet hours use a UTC start hour inclusive and end hour exclusive. Checks continue.
Unchanged alert sets are deduplicated across restarts. A new unresolved alert during quiet hours
is eligible on the next cycle outside the window. Summary counts represent recorded cycles and
new alert decisions, not delivery receipts. Check the service logs if no cycle completes.

In **Overview**, select **24 hours** or **7 days**. Desktop alerts require browser permission,
a secure context or localhost, and the visible overview with refresh enabled. Preferences stay
in the browser. The newest cycle must be less than two minutes old for a desktop notification.
The host marks a recurring worker overdue after two configured intervals plus five minutes.
One-time checks cannot clear a missed recurring heartbeat. The status command returns 3
when no recurring cycle exists or the last recurring check is overdue. Use the same state
directory as the worker. A heartbeat does not replace a service supervisor.

The first cycle after a UTC day or Monday-based week boundary archives a signed summary
for the preceding period if it contained cycles. The archive command returns up to 60
recent daily and weekly summaries. It does not reconstruct periods missed during extended
downtime. Rolling summaries are still available at any time. See [Fleet setup](fleet.md)
to share only a signed cycle summary with your reporting hub.

![Local protection status with a synthetic finding](protection.png)

The optional [systemd unit](../scripts/systemd/attesta-protect.service) uses an unprivileged user,
local sockets, resource limits and restart on failure. Review paths and create the service account,
working directory and local installation before enabling it. Check access with the service account
first. Keep the same protected state directory for all commands. Install only on an authorized host.

## Guided recovery

Open **Scan history → Guided recovery**. Choose a recent unexpired snapshot, verify the original
identity and run the displayed drill locally. Refresh after each command. A verified drill enables
the preview step. If a changed-file plan exists, compare its ID, file list and backups in the
terminal before using the confirmation command. Stop on mismatches, failures or incomplete attempts.
The guide reads recent history only. It never executes a restore. Use the CLI for older records,
rollback and detailed output.

## Linux hardening assessments

Run `attesta --no-banner hardening assess` directly on a Linux host to evaluate that
environment. The default profile `linux-services-v3` contains 59 checks. Use `--base-only` for the original
21 kernel, SSH, file permission and account checks. The expanded profile also reads local UFW,
Nginx, Apache, PHP, PostgreSQL, MySQL, Redis, Docker, Laravel and certificate configuration.
It also checks login defaults, journal persistence and sealing configuration, audit logging and
disk-full policy, and daily APT refresh and unattended upgrade directives. These are configuration
observations only. Review effective PAM settings, journald overrides, sealing keys, actual update
history, logging capacity and availability requirements with the system owner.
Override distribution-specific locations with repeated options such as
`--config php=/etc/php/8.3/fpm/php.ini --config certificate=/etc/ssl/site.pem`.
These file checks cannot establish runtime state or resolve every include and override.
Missing services can yield unknowns. The certificate checks cover dates only. No configuration is
changed. The command records the signed report in Attesta and emits JSON. Open **Scan history**
for the latest reports, or use authenticated `GET /api/hardening/history`.

Exit code 0 means every check passed, 1 means an operational error, 2 means failures with full
coverage, and 3 means unknown checks are present. Review both failures and unknowns. File metadata
checks do not evaluate ACLs. The account checks do not read password hashes. SSH uses local
`/usr/sbin/sshd -T` and does not evaluate per-user Match blocks. Missing permissions or unavailable
inputs produce unknown results. Container results describe the container namespace.
This starter policy is not a CIS certification or a complete configuration audit.

### Interpreting the dashboard

The overview shows the latest local hardening assessment when evidence verification succeeds.
Pass rate is passes divided by all checks. Coverage is passes plus failures divided by all checks.
Percentages round down and unknowns never earn credit. The dashboard compares matching profiles
and check identifiers from the last 12 assessments on this installation. Keep one environment per
database for meaningful comparisons. Search checks or advice and filter by severity and result.
The JSON download contains all checks and the chart data regardless of filters. It is a summary,
not an independently verifiable evidence export. Treat it as sensitive.

The optional 30-second refresh pauses when the tab is hidden. It refreshes recorded results
without initiating a scan. The evidence timeline shows the latest 12 event types and local times.

![Filtered Linux hardening panel using synthetic service settings](hardening.png)

## File integrity and local recovery

No external API keys are needed. Keep the operating system account, database, working directory,
signing key and vault consistent across commands. Protect the ledger because it contains file
names, hashes and metadata. Start with a known-good directory. Keep the ledger, secrets, vault
and managed rules outside it. Use a host installation to work with host files.

### Approve an inventory

```bash
attesta --no-banner integrity baseline /srv/site
attesta --no-banner integrity approve BASELINE_ID
attesta --no-banner integrity check BASELINE_ID
attesta --no-banner integrity monitor BASELINE_ID --interval 300
```

Replace the example IDs with the values from the preceding commands. Review the proposed
inventory before approving. Approval rechecks the tree. Baselines contain metadata and hashes,
so create separate backups while files are trusted. A check exits 0 for unchanged, 1 for
operational errors, 2 for drift or 3 for incomplete coverage. Files larger than 32 MiB,
links, special files, unreadable entries or exceeding 10,000 entries prevent approval.
Unix owner, group, permissions and SHA-256 changes are tracked. Windows ACLs are outside
this profile. A rename appears as a deletion and creation. No automatic rebaselining occurs.

The monitor watches change events and performs periodic full checks, including signed
heartbeat reports. Use `--scheduled-only` for periodic checks alone. Run in the foreground
or adapt [the optional systemd template](../scripts/systemd/attesta-integrity@.service) using
the baseline ID as the instance name. Use the same state directory as the CLI. Configure
monitor access to the target tree and size storage for ledger growth. After a trusted deployment,
propose a new inventory, compare it with the original, approve it and switch the monitor.

```bash
attesta integrity compare OLD_ID NEW_ID
attesta integrity history --limit 5
attesta integrity retire OLD_ID
```

Retirement is irreversible and stops checks and restores using that ID. Verify replacement
backups before retiring the old baseline. History remains available.

### Back up before drift and review a recovery plan

```bash
attesta recovery backup BASELINE_ID config/site.conf
attesta recovery verify BACKUP_ID
attesta recovery plan BACKUP_ID
attesta recovery apply PLAN_ID
attesta integrity check BASELINE_ID
attesta recovery history --limit 5
attesta recovery rollback PLAN_ID
```

Run the first two commands while the file matches the approved baseline. Use the exact
relative path shown in the inventory. Backups are encrypted locally in the same private
vault as quarantine. Keep an independent protected copy of the complete vault, key,
ledger and signing identity. A backup on the same host alone cannot recover a lost disk.

The plan command records a preview without writing to the target. An unchanged file needs
no plan. Before applying, review the path, hashes, permissions and ownership, and stop writers.
A confirmed apply checks for intervening edits, saves a verified safety copy of an existing
file, stages the approved bytes and checks the result. Rollback of a replacement restores
the previous file, which may contain unwanted changes. Rollback of a missing-file restore
removes the restored file after preserving an encrypted copy. Both operations require
confirmation unless explicitly passed `--yes`. Review the recovery history after an interruption.
A request without a verified result is not proof of success.

The single-file workflow operates locally in a trusted directory with existing parents.
It excludes symlinks, hard links and special mode bits. Existing Linux targets with extended
attributes are refused. Original timestamps, ACLs, extended attributes and Windows security
descriptors are not backed up. Use filesystem-native recovery for those requirements.
Attesta does not restart services, test application behavior or automatically revert packages.
The remote runbook rollback endpoint provides instructions only.

Scan history shows signed event summaries for integrity and recovery. The corresponding
read-only endpoints are `GET /api/integrity/history` and `GET /api/recovery/history`.
Local CLI history includes the full file details. No HTTP endpoint can initiate a file restore.

### Directory backups and scheduled recovery drills

Use a separate, approved baseline for each trusted directory. Snapshot creation requires every
entry to match. It refuses to promote unexpected drift into a known-good backup. This is for
static application and configuration trees. Use native consistent backups for live databases.
Keep the state directory and vault outside the protected tree. Run one writer per recovery plan
and do not run expiry concurrently with recovery.

```bash
attesta recovery snapshot BASELINE_ID
attesta recovery drill SNAPSHOT_ID
attesta recovery restore-copy SNAPSHOT_ID /srv/isolated-review
attesta recovery schedule BASELINE_ID --once
attesta recovery schedule BASELINE_ID --interval 86400
```

A snapshot encrypts regular files separately and records the inventory in the signed ledger.
A drill decrypts into temporary storage, verifies every file hash and discards the temporary copy.
Allow free space for the whole tree and use a private, encrypted temporary filesystem when needed.
The separate restore-copy operation leaves a new private directory for inspection. It never
overwrites an existing directory and intentionally uses restricted permissions.

The foreground scheduler backs up and drills immediately, then sleeps between runs. On an error
it stops and reports the failure. For restart-independent Linux scheduling, use the optional
[service](../scripts/systemd/attesta-backup@.service) and [timer](../scripts/systemd/attesta-backup@.timer)
templates in the systemd system unit directory. Review their account, CLI path, mount access and
environment. After a successful manual run, reload systemd and enable the desired instance
`attesta-backup@BASELINE_ID.timer`. Check the service journal and the latest drill after each run.

Retention defaults to keeping every set. Preview with
`attesta recovery retention BASELINE_ID --keep 7`. Adding `--apply` permanently removes older
snapshot blobs after verifying the retained sets. Adding `--keep 7` to the scheduler opts into
automatic expiry. Expiry is scoped to the given baseline. It leaves signed history, single-file
backups, quarantine and rollback safety copies intact. Old plans that reference expired snapshots
cannot be applied. Keep an independent off-host copy before opting in.

### Reviewed remediation

```bash
attesta recovery plan-tree SNAPSHOT_ID
attesta recovery apply-group PLAN_ID
attesta integrity check BASELINE_ID
attesta recovery rollback-group PLAN_ID
```

Tree recovery restores changed or missing tracked files and recreates missing subdirectories
with private permissions. It leaves additional files and existing directory metadata alone.
Review remaining differences and permissions after recovery. Restore a missing root with
restore-copy into a fresh path. Stop concurrent writers first. Multi-file recovery is not atomic.
Attesta checks for stale files, saves safety copies before writing, verifies results, and attempts
to reverse completed writes on failure. Review the signed history after errors or interruption.
Rollback can reintroduce unsafe content. It will refuse intervening edits.

For configuration changes, use an approved, unchanged file with one unambiguous assignment.
The available policies turn off PHP display_errors, expose_php or allow_url_include, or disable
Laravel APP_DEBUG. The preview stores an encrypted candidate. Use the same apply-group and
rollback-group commands as above. Verify the policy again after application. A successful
intentional edit will still be visible as integrity drift until you review a new baseline.

```bash
attesta recovery plan-config BASELINE_ID php.ini php.display_errors --service nginx
attesta recovery health nginx
attesta hardening assess --config php=/etc/php.ini
```

Optional `--service` on either plan requires the chosen local systemd service to be active
before and after application. Unknown or inactive status blocks application or triggers
compensation. The check covers unit activation only. It does not reload services, validate
application responses, or establish that a daemon has adopted the new configuration.
Validate with the application's own tools before a controlled reload and verify its behavior
afterwards. These workflows never require a cloud credential.

### Disaster recovery runbook

1. **Prepare independent copies.** Record the release, baseline and snapshot IDs and verified
   ledger count off host. Pause all writers, including timers, monitors and the API. Save a
   consistent copy of the SQLite database including associated WAL state or use a PostgreSQL
   logical backup. Preserve the matching signing identity, vault including its encryption key,
   service settings, roles and managed rules. For Compose preserve the identity and credentials
   volumes as well. Protect copies and keys with separate access controls. Resume writers.
2. **Isolate the incident.** Stop writers and scheduled jobs. Preserve the affected data and
   logs before recovery. Select a verified backup from before the incident. Work on a clean,
   isolated replacement host with the same application version and services disabled.
3. **Restore Attesta state.** Restore the database, vault, keys and settings as a matched set.
   Check restrictive permissions and absolute paths. Run `attesta status --json` and compare
   the ledger count with the independent record. Stop on mismatches or an unexpectedly empty
   database. Use `attesta recovery history` to confirm the intended snapshot ID.
4. **Rehearse.** Run a recovery drill, then restore-copy into a fresh staging directory.
   Compare content with the approved inventory. Review unexpected files, scan staged content,
   restore required ownership, ACLs and service-specific metadata from trusted records.
   Restore database backups separately with the database's native tools.
5. **Cut over deliberately.** Validate configuration, restart one service at a time, verify
   service activation and application-specific behavior, then run hardening and integrity checks.
   If verification fails, stop and revert to the preserved state. Keep the affected data until
   incident review is complete. Rotate any credentials that may have been exposed.
6. **Resume and document.** Confirm a fresh signed drill, test the next scheduled run, re-enable
   monitors and record the recovery outcome, remaining exceptions and elapsed recovery time.

### Local overview

The dashboard and `attesta status` share the same overview. Use `attesta --no-banner status --json`
for automation. The CLI exits nonzero on invalid evidence. An empty ledger is distinct from a
verified history. Vulnerability counts represent the latest result per asset and rule. The other
panels show the last recorded event of each kind, not a fleet-wide clearance. Refresh after changes.

### Manual containment and recovery

Scanning leaves files in place. Review each match before explicitly confirming quarantine.
The CLI checks the signed scan and current hash, rejects hard links, and verifies an encrypted
AES-GCM copy before moving the original. Stop writers first. Quarantining a file cannot stop
an already running process. Restore refuses an occupied destination and restores bytes only,
without original ownership, permissions, timestamps or other filesystem metadata.
Restored files use owner-only mode on Unix and inherited ACLs on Windows. The encrypted backup remains.
Keep the restore location isolated until the file is reviewed. Use `--yes` only after review.

The default vault is `~/.attesta-quarantine`. Set `ATTESTA_QUARANTINE_DIR` to a private directory
on the same filesystem as the file, outside application and release directories. Restrict its
Windows ACL to the service owner. Back up the entire vault including `vault.key`, the database and
the signing key together. Manifests contain original paths in plaintext. If interrupted, inspect
the ledger request ID and corresponding vault folder for a preserved `pending` file before retrying.
Do not discard the vault or replace missing keys.

Compose persists the vault under `/data/quarantine`. Container scans only see container files
and explicitly mounted paths. Use a host installation for host quarantine. The HTTP API is
read-only for malware history and cannot move host files.

## First run, reports and deployment checks

Use a private working directory per installation. After installing the Python package, run
`attesta init` once there. It initializes the schema, copies missing starter rules and reports
the local password file location without printing the password. Reuse the working directory
for subsequent commands or configure absolute state paths. No third-party keys are needed.
To try the five-host demo, use a separate empty database. Seeding refuses existing assets,
advisories, scans or evidence. Never use demo observations as evidence for production hosts.

```bash
attesta doctor
attesta console
attesta --no-banner report --state exposed --format csv --output exposed.csv
attesta --no-banner report --severity high --history --format html --output review.html
attesta --no-banner report --search nginx --format json
```

The interactive console supports Tab completion and arrow-key history for recognized commands.
Use `status`, `doctor`, `findings`, `exposed`, `unknown`, `help` or `exit`. It never executes shell
commands. The browser's Reports view uses the same filters and supports saved preferences,
pagination and CSV, JSON and printable HTML downloads. Saved filters omit search text.
Exports include at most 10,000 rows. Narrow filters for larger queries. Reports may contain
sensitive asset names. Restrict access to exported files. Printing an HTML report to PDF is
optional. Reports summarize the local database and are separate from cryptographic proof.

### Release checklist

- Enable the repository-local pre-commit guard with `git config --local core.hooksPath .githooks`
  after reviewing it. Run `python scripts/check_secrets.py` to check the Git index. CI repeats
  the check, and the ZIP builder checks the release contents before replacing the output.
  These checks cover known runtime file types, SQLite headers and PEM private keys. Review
  staged changes for application-specific secrets as well.
- Use the included packaged deployment checks in an empty disposable environment. They exercise
  concurrent dashboard reads, a PostgreSQL dump restored into a separate temporary database,
  signature verification, API restart and a Linux container with networking disabled.
  Treat these as regression checks. Size production resources and recovery objectives from
  representative workloads. Operate one API worker per deployment.
- Rotating collector credentials stores a digest. Older collector credentials are converted
  after their next authenticated push. Identical accepted payloads within the timestamp window
  return HTTP 409. Resend only genuinely new observations.


- Build the source bundle with `python scripts/build_release.py`. Check the accompanying
  SHA-256 file against a trusted copy. A checksum does not authenticate the publisher.
  Building a fresh image or installing dependencies may need network access.
- Before a Compose upgrade, stop writers and back up the database, credentials and identity
  volumes as a matched set. The API now runs under UID/GID 10001. The initialization
  container adjusts ownership of the dedicated identity volume and grants the API group
  read access to the database password. Keep these volumes exclusive to Attesta.
- Start one API instance. Check `/health` for liveness, `/ready` for local storage availability,
  then run `docker compose exec api attesta --no-banner doctor --json` to validate the ledger,
  YARA and rule fixtures. Treat missing rules and invalid evidence as release blockers.
  The readiness endpoint is a lightweight check. It does not verify every signature.
- Keep the dashboard and API loopback-only. Do not expose Basic authentication over plaintext
  networks. Keep remote apply disabled by default. Review permissions and restore a backup
  in an isolated environment before enabling scheduled jobs.
- Use the disposable deployment checks in the CI workflow for acceptance. Never run the
  demo seed or Linux smoke test against live storage. Validate behavior under expected load,
  storage growth and power-loss conditions before production rollout.

## Setting Up a Target Server (Least-Privilege SSH)

On any Linux server you want Attesta to inspect, create a restricted read-only `attesta` user:
```bash
sudo ./scripts/setup-readonly-ssh.sh attesta
```
Then add your Attesta collector's public key to `/home/attesta/.ssh/authorized_keys` and add the host in the **Inventory** tab.

---

## CLI Usage

```bash
# Test a rule against its vulnerable/fixed/mitigated/unknown fixtures
attesta rule test rules/nginx-mp4-rce.yaml

# Scan a local fixture or repo
attesta scan rules/nginx-mp4-rce.yaml --fixture rules/fixtures/nginx_vuln.yaml
attesta scan rules/laravel-livewire-rce.yaml --repo /path/to/laravel-app

# Launch local API and API documentation
attesta ui --host 127.0.0.1 --port 8000
```

---

## Running Tests

```bash
python -m pytest -q

```

## Deployment checks

Keep local role passwords, evidence and YARA signing keys, and the quarantine key in private directories.
Each must be a regular file with one link. On Linux, use the service account as owner and mode 0600
or 0400. Check existing files before upgrading. Windows administrators should restrict access with NTFS ACLs.
Preserve the original vault and evidence keys when correcting permissions.

For a disposable Compose deployment only, after running `scripts/check_demo.py` and the restore drill,
run the following from the project directory using the same Compose project name.

```sh
docker compose exec -T api python - --populate-disposable-demo < scripts/check_load.py
```

This adds 9,995 paused synthetic assets and makes 10,000 local requests across six endpoints.
Omit the flag for a read-only repeat. The six-record ledger stays small throughout the benchmark.
Use separate staging tests for large evidence histories, concurrent scans, failover and prolonged load.
The benchmark uses the deployment's local admin file. It requires no external API key.
