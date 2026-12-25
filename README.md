# Attesta

[![Verify](https://github.com/mishu1507/Attesta/actions/workflows/attesta-verify.yml/badge.svg)](https://github.com/mishu1507/Attesta/actions/workflows/attesta-verify.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

**Did the fix work?** Attesta checks server configuration and package evidence against supported advisories, records signed findings, and helps you spot changes after a deployment. Run local YARA scans, monitor file integrity and rehearse recovery from the same toolkit.

Self-hosted · Local credentials · **No external API key required**

> **Upgrading an older installation?** A retired signing key and database remain in Git history. Read the [incident and rotation instructions](docs/manual.md#required-action-for-older-installations) before starting an existing deployment.

## Can a server return 200 and still be misconfigured?

[Watch Attesta catch and repair a missing HTTP header](docs/server-demo.mp4)

After [local installation](docs/tour.md#install-locally), run this from the checkout
with the Attesta environment active.

```sh
python scripts/server_demo.py
```

The demo starts a temporary loopback web server. The page stays up while a cache
setting goes missing. Attesta detects the edit, restores the file and checks the
baseline. A second HTTP request confirms the header is back. Then a file watcher
catches a harmless YARA test marker. The final example compares two synthetic
Livewire snapshots for an RCE advisory. No vulnerable app is installed.

## Terminal and web dashboard

[Watch the CLI and dashboard walkthrough](docs/attesta-tour.mp4) · [Follow along on Windows, Linux or macOS](docs/tour.md)

Use `attesta --help` for commands, `attesta console` for an interactive session, or
`attesta --no-banner status --json` for automation. Run `attesta dashboard` in the
same state directory to review those results in your browser. The CLI works independently.

## Check a server from the terminal

Run from the same private state directory as your recurring protection worker.

```sh
attesta health
attesta --no-banner health --path /var --disk-limit 90 --memory-floor 10 --json
attesta --no-banner health --watch 300 --path /var --also /srv --service nginx --require integrity --json
attesta digest
```

The watcher checks every five minutes. It groups changes into one update and prints
a daily digest. Run the last command in a second terminal for the latest summary. Omit
`--service nginx` if that service is not expected. [Configure alerts](docs/operations.md#quiet-health-monitoring).

This checks selected filesystems, Linux memory availability, evidence signatures and the
latest recurring protection cycle in this installation. A one-time scan cannot clear
a missed heartbeat. Review the output before treating the server as healthy.
Exit 0 means the checked signals passed, 2 means review, 3 means incomplete or stale,
and 1 indicates a command failure. Invalid command arguments may also return 2.

Disk usage at or above 90% and Linux available memory below 10% trigger review by
default. Memory comes from /proc/meminfo and can reflect host memory inside a container.
For multiple workers sharing a ledger this checks only the most recent one. For
multiple hosts, use [fleet status](docs/fleet.md). Each check verifies the full
ledger, so measure runtime before scheduling it frequently.

## Try five synthetic servers

Install Python 3.11+ and Docker Compose v2 or newer. The first build downloads dependencies. Run these commands in a terminal with Docker running. Windows users can substitute `py -3` for `python3`.

```sh
git clone https://github.com/mishu1507/Attesta.git
cd Attesta
python3 scripts/start.py --demo
```

Open [the local dashboard](http://127.0.0.1:8080/) and sign in as **admin**. Read the generated password in a private terminal.

```sh
docker compose -p attesta-demo exec api cat /data/admin.key
```

Open **Reports** and filter for **exposed**. You should see two of five observations. One host has insufficient evidence and stays **unknown**. These observations are synthetic. No external servers are contacted by the demo assessment.

![Attesta dashboard with five synthetic hosts and local evidence status](docs/dashboard.png)

Run `python3 scripts/start.py uninstall --demo` to remove the demo containers and keep their volumes. Run `python3 scripts/start.py` for a separate, empty installation. Both use the same local ports, so run one at a time.

## Pick a workflow

| Goal | Start here |
| --- | --- |
| Install locally without Docker, repair or upgrade | [Installation and operations](docs/operations.md) |
| Check files with YARA and local SHA-256 lists or review quarantine | [Local malware assessment](docs/manual.md#local-yara-assessment) |
| Schedule offline checks, service monitoring and backup drills | [Continuous protection](docs/manual.md#continuous-protection) |
| Enroll servers, verify signed summaries and check group coverage | [Fleet setup](docs/fleet.md) |
| Rehearse a restore and review the plan | [Guided recovery](docs/manual.md#guided-recovery) |
| Review 59 Linux checks and compare recent assessments | [Hardening dashboard](docs/manual.md#linux-hardening-assessments) |
| Track file changes and rehearse a restore | [Integrity and recovery](docs/manual.md#file-integrity-and-local-recovery) |
| Export findings and verify local readiness | [Reports and deployment](docs/manual.md#first-run-reports-and-deployment-checks) |
| Review detection scope | [Shipped rules](rules/) and [test fixtures](rules/fixtures/) |

The starter advisory rules cover a small set of nginx and Laravel Livewire scenarios. Review each rule and its platform requirements before relying on a finding. A valid signature verifies the record against the local identity. It cannot establish that the source observation was complete.

The Docker stack sees its own filesystem. Use the local CLI on a machine you administer for host file checks. Keep the dashboard on loopback. Optional feeds and external integrations may need internet access or their own credentials.

## Multi-server reporting

The Fleet view groups signed protection reports by environment and team. Transfer reports
offline or use a dedicated mutual-TLS listener. The hub cannot issue commands through this channel.
[Set up a reporting hub](docs/fleet.md) with a separate signing identity for each machine.

![Fleet dashboard with synthetic server reports](docs/fleet.png)

## Project

[Operator manual](docs/manual.md) · [Roadmap](ROADMAP.md) · [Changes](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Apache 2.0](LICENSE)
