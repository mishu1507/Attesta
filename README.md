# Attesta

**Prove security vulnerabilities are closed on every host — with tamper-evident evidence.**

Attesta takes a security advisory, checks whether your servers and repositories are actually exposed (including distro backports and effective server configuration), guides you through **zero-downtime mitigation** or **full patching**, re-verifies on a schedule to catch **drift**, sweeps for signs of compromise over the **exposure window**, and exports **Ed25519-signed** proof (`Client One-Pager`, `OpenVEX`, `CSAF 2.0`).

---

## Why Attesta?

When a critical CVE drops (like an nginx protocol flaw or Laravel/Livewire RCE), version-only scanners break in four ways:
1. **Config fixes are invisible** — scanners can't see that `mp4;` is disabled in `nginx -T` or a vulnerable PHP symbol isn't reachable.
2. **"Patched" is assumed, not verified** — the next deploy quietly reverts your fix.
3. **Patching doesn't remove an earlier backdoor** — nobody sweeps the window the host was exposed.
4. **Evidence is screenshots & spreadsheets** — clients and auditors want verifiable proof.

Attesta ends every check in one of **six deterministic states** (never using an LLM to decide verdicts, and never treating `Unknown` as safe):
`exposed` · `patched` · `backport_patched` · `mitigated_by_config` · `not_applicable` · `unknown`

---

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

The built-in rules cover two test markers plus PHP, Office autorun text, encoded script and ransom note heuristics. A match can be a false
positive, and no match does not establish safety. Add a reviewed local YARA file with
`--rules` to extend coverage. Includes are disabled. Keep rules outside the scan target.
Reports include SHA-256 hashes, paths, rule names and descriptions. Protect the ledger
and allow for its growth. The dashboard shows recent summaries under **Scan history**
when the CLI and API share a database and signing identity.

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

An optional [systemd example](scripts/systemd/attesta-monitor.service) uses an unprivileged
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

### Linux hardening assessments

Run `attesta --no-banner hardening assess` directly on a Linux host to evaluate that
environment. The default profile contains 47 checks. Use `--base-only` for the original
21 kernel, SSH, file permission and account checks. The expanded profile also reads local UFW,
Nginx, Apache, PHP, PostgreSQL, MySQL, Redis, Docker, Laravel and certificate configuration.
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
or adapt [the optional systemd template](scripts/systemd/attesta-integrity@.service) using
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
[service](scripts/systemd/attesta-backup@.service) and [timer](scripts/systemd/attesta-backup@.timer)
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

## Quick Install

### Option 1: Clone From GitHub (Recommended)
```bash
git clone https://github.com/mishu1507/Attesta.git
cd Attesta
chmod +x scripts/install.sh scripts/setup-readonly-ssh.sh
./scripts/install.sh
```
- **With Docker Compose:** Starts PostgreSQL, FastAPI (`:8000`), and the React UI (`:8080`).
- **Without Docker:** Installs the `attesta` CLI & API locally via `pip`.

### Option 2: Direct Download (`.zip`)
Download the repository or release zip directly onto your server:
```bash
curl -L https://github.com/mishu1507/Attesta/archive/refs/heads/main.zip -o attesta.zip
unzip attesta.zip
cd Attesta-main
chmod +x scripts/install.sh scripts/setup-readonly-ssh.sh
./scripts/install.sh
```
*(Or build a source bundle (installation still needs dependencies) locally with `python scripts/build_release.py` → `dist/attesta-bundle.zip`.)*

### Option 3: Local Dev Mode (Backend + Frontend)
```bash
# Backend
pip install -e ".[dev]"
uvicorn attesta.api.app:app --host 127.0.0.1 --port 8000

# Frontend (in another terminal)
cd frontend && npm install && npm run dev
```
Open **http://127.0.0.1:5173/** and click **Seed 5-Host Demo** to run the 7-stage loop immediately.

---

## Key Features

- **Fixture-Tested YAML Rules:** Every rule ships with `vulnerable_fixture` and `fixed_fixture` tests (`attesta rule test rules/nginx-mp4-rce.yaml`). Rules that fail tests cannot be approved.
- **Automated Rule Generation & AI Drafter:** Auto-generate tested rules across `ubuntu-20.04/22.04/24.04`, `debian-11/12`, `alpine-3.20`, and `Packagist/npm/PyPI`, or draft config rules from advisory prose with sentence citations.
- **Read-Only Least-Privilege SSH + Push Collector:** Strict allowlist of read-only inspection commands (`nginx -T`, `dpkg-query`, `composer.lock` + PHP reachability), `~/.ssh/config` & `.pem` support, plus a zero-SSH `/api/collector/push` endpoint.
- **Mitigate (Zero-Downtime) vs. Patch Console:** Interactive `attesta>` remediation console with copy-pasteable commands, downtime warnings, canary-first dry-runs, and rollback steps.
- **Drift Detection & Exposure-Window Compromise Sweep:** Re-verifies closed hosts and sweeps `/tmp`, listening sockets, and accounts over the exact exposure window.
- **Tamper-Evident Evidence & Exports:** SHA-256 hash-chained, Ed25519-signed ledger + **Client One-Pager**, **OpenVEX v0.2.0**, and **CSAF 2.0** exports + Read-Only **Auditor View**.

---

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

# Launch local API & UI
attesta ui --host 127.0.0.1 --port 8000
```

---

## Running Tests

```bash
pytest backend/tests/test_attesta_core.py -k "not ai_rule_drafter" -v
pytest backend/tests/test_tier2.py -v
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
