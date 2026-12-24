# Fleet setup

Use one reporting hub and a separate private Attesta installation on each authorized machine.
The hub stores signed protection summaries. It does not use SSH, discover machines or send
commands. No provider account or external API key is required. File exchange works offline.
For network reporting you provide a TLS certificate authority and separate TLS credentials.

## One server, offline

1. On the server, work in a private state directory outside the scanned tree. Run a protection
   cycle, then read the public identity. A cycle that finds problems can exit 2 or 3 and still
   produce a report. Review the result before sharing it.

```sh
attesta init
attesta protect run /srv/site --once
attesta fleet identity
attesta fleet export web-01 web-01.json
```

2. On the hub, use a different installation directory, database and signing identity. Obtain the
   server's public hex value through a trusted channel. Replace PUBLIC_HEX below and verify
   the returned fingerprint independently before accepting reports. Never copy a private signing
   key or use the same key on two servers. Choose a stable lowercase server name.

```sh
attesta init
attesta fleet enroll web-01 PUBLIC_HEX --group web --environment stage
attesta fleet policy web --environment stage --require integrity --require backup --max-age 7500
```

3. Transfer the signed JSON privately to the hub. Use the following commands in the hub directory.

```sh
attesta fleet import web-01.json
attesta fleet status --group web --environment stage
attesta dashboard
```

Open **Fleet**. The first example checks only malware, so the policy correctly reports missing
integrity and backup checks. On the server, use approved local IDs to include those checks.

```sh
attesta protect run /srv/site --baseline BASELINE_ID --snapshot SNAPSHOT_ID --interval 3600
```

Each export writes a new file without overwriting existing files. Export after a new cycle.
The hub accepts reports completed within 24 hours, with at most two minutes of forward
clock skew. It rejects duplicates, older sequences, earlier timestamps, revoked identities,
unknown servers, invalid signatures and payloads over 8 KiB. Keep clocks synchronized.

## Policies and roles

A policy applies to one exact group and environment. Malware coverage is always required.
Additional requirements can include integrity, hardening, backup or a supported service check
such as `service.nginx`. The default maximum report age is 7,500 seconds. An explicit policy
replaces that group's requirements. It does not activate checks remotely.

To distribute a signed copy for review, run these commands on the hub.

```sh
attesta fleet identity
attesta fleet export-policy web web-policy.json --environment stage
```

Transfer the policy privately. Verify the hub public key through a separate trusted channel.
On the server, replace HUB_PUBLIC_HEX and REVISION with trusted values from the hub.

```sh
attesta fleet verify-policy web-policy.json HUB_PUBLIC_HEX web --environment stage --minimum REVISION
```

Verification checks the signature, group, environment, minimum revision and seven-day validity
window. Record the latest trusted revision independently. The operator decides which local
settings to change. Policy files contain no commands.

The local hub CLI manages enrollment and policy. Dashboard admin, operator and auditor accounts
have read-only access to the full fleet. Group and environment filters are for organization.
Use independent hubs for mutually untrusted tenants. Keep CLI, database and key access restricted.

To retire a server, run `attesta fleet revoke web-01` on the hub. This permanently retires the
name and key in this ledger. Retain the old history. For a replacement, verify a fresh identity
and enroll a new name. Revoke its transport certificate through your own CA as appropriate.

## Bulk operations on the hub

Prepare a trusted JSON Lines file with one object per line. Replace PUBLIC_HEX with the
64 lowercase hexadecimal characters from that node. Limit each line to 1,024 bytes.

```json
{"name":"web-02","public":"PUBLIC_HEX","group":"web","environment":"stage"}
```

Preview first. Verify every fingerprint independently and keep the reviewed file private
and unchanged until applying. The second command reads the file again.

```sh
attesta fleet enroll-batch inventory.jsonl
attesta fleet enroll-batch inventory.jsonl --apply
attesta fleet import-batch web-01.json web-02.json
attesta fleet move web-02 web production
attesta fleet status --environment production --gate --require-recurring
```

Each batch accepts up to 500 entries in one transaction. Duplicate enrollments or invalid
reports abort the batch. Supply reports in increasing sequence order for each server.
Moving a server retains its identity and history. The destination policy immediately
evaluates the latest observation, even if it predates the move. Upgrade all readers before
moving members because older versions ignore move events.

The gate ignores revoked members and exits 3 for an empty active selection or any status
other than current. Adding `--require-recurring` also rejects one-time observations and
implies the gate. Exit 0 means the selected active members passed. Check the exit code
before interpreting the JSON, since verification and database errors also fail the command.

## Reliability drills

With the project installed, run from the source directory on a disposable test machine.

```sh
python scripts/check_endurance.py --assets 100000 --nodes 55 --max-cycle-seconds 15
python scripts/check_endurance.py --nodes 10 --seconds 259200
```

The first profile exercises 13 cycles, including history rollover. The second requests
a 72-hour soak with up to 60 seconds between cycles. Each uses temporary SQLite storage,
paused asset rows and synthetic signers. A child exits before committing an evidence write.
A connection-local page limit then forces a database-full error. The drill reopens the
database, verifies committed state, submits signed batches and checks the dashboard model.
It prints JSON timing and size measurements. A cycle includes signing, importing and reading
the fleet. Full ledger verification costs grow with history. Monitor disk space and timings
on long runs. The default cycle limit is 120 seconds. These exercises do not measure browser
concurrency, live host scanning or PostgreSQL throughput.

## Optional mutual TLS

Run the listener separately from the dashboard. Use an organization-controlled CA, a server
certificate whose name matches the hostname used by clients, and an individual client certificate
for each server. Use PEM files. Restrict each private key to its service account. Use a dedicated
private interface and firewall. The example uses a private DNS name that you must replace.

```sh
attesta fleet listen client-ca.pem hub.pem hub.key --host hub.internal --port 9443
```

On an enrolled server, run the publisher alongside the existing protection worker after the
first completed cycle. Omit `--every` to publish once.

```sh
attesta fleet publish web-01 hub.internal server-ca.pem node.pem node.key --every 300
```

The listener defaults to loopback and accepts only POST /report. TLS authenticates CA-issued
clients. The enrolled Ed25519 key separately authenticates each server report. The publisher
polls the local ledger, sends the latest result and retries on a later poll after transport
failures. A restarted publisher may receive a duplicate rejection until a new cycle completes.
This is latest-state reporting, not guaranteed delivery of every cycle. There is no remote
remediation interface. Keep the regular dashboard on loopback.

## Reading the results

The dashboard displays up to 12 recent accepted reports per server and pages 20 servers at a
time. Select a status to filter, expand a server to review history, or export the filtered JSON.
Refresh manually or once per minute with the tab visible. The full signed records remain on the hub.

- **Waiting** means enrolled without an accepted report.
- **Overdue** means the last cycle is older than its group policy permits.
- **Incomplete** means required checks are missing or a check could not complete.
- **Review** means at least one check requires attention.
- **Current** means no reported check needs attention and required coverage is present.
- **Revoked** means additional reports are refused.

One-time and recurring observations are labeled separately. Freshness describes the latest
observation, not proof of an active service. Use `attesta protect status` on the server to check
the recurring worker. A compromised server can make untruthful claims with its own key.
Reports omit file paths, raw logs, review reasons and credentials. Protect server names,
service names and counts as operational metadata. The dashboard JSON is a convenience export,
not a replacement for the signed report or original ledger.
