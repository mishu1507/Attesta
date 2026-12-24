# Installation and operations

Run commands from the repository root. Start with `python3 scripts/start.py --guided` for a choice of Docker demo, empty Docker deployment or local Python installation. On Windows use `py -3` in place of `python3`. Install Python 3.11+ first. The Linux shell wrapper `bash scripts/install.sh` selects Docker Compose when available and otherwise sets up a local virtual environment.

## Docker Compose

Install Docker with Compose v2 or newer and start the engine. Use a trusted local Docker context. Allow downloads for the first build. Ports 8000 and 8080 must be free on loopback. Keep the same checkout and project name for subsequent commands.

| Command | Effect |
| --- | --- |
| `python3 scripts/start.py` | Start the attesta-local project with persistent volumes |
| `python3 scripts/start.py --demo` | Start attesta-demo with its own volumes and load five synthetic hosts on first use |
| `python3 scripts/start.py check` | Check dashboard readiness, installed rules, storage, YARA and ledger |
| `python3 scripts/start.py repair` | Rebuild and recreate containers, retaining named volumes |
| `python3 scripts/start.py upgrade` | Tag running application images as previous and build from this checkout |
| `python3 scripts/start.py rollback` | Use the previous local API and frontend images |
| `python3 scripts/start.py uninstall` | Remove containers and project network, keeping images and named volumes |

Append `--demo` to **each** management command for the demo. These commands do not migrate an earlier plain `docker compose` deployment. Check `docker compose ls -a` before switching. In the [manual](manual.md), add `-p attesta-local` or `-p attesta-demo` after `docker compose` when targeting these projects.

Sign in at http://127.0.0.1:8080/ as admin. Read credentials privately with `docker compose -p attesta-local exec api cat /data/admin.key`. Replace the project name for demo mode. Keep demo observations out of production evidence.

### Upgrades and troubleshooting

1. Stop external writers and preserve a matched backup of PostgreSQL, credentials, signing identity and vault. Verify a restore in isolation. Review [the earlier key incident](manual.md#required-action-for-older-installations).
2. Check out the reviewed version. With the existing stack running, use upgrade, then check. Only the most recent pair of application images is retained by the previous tags.
3. Image rollback requires compatible database and Compose versions. It cannot reverse migrations or restore deleted records. For incompatible versions use the corresponding source revision and matched backup in an isolated recovery environment.
4. For a failed start, check `docker compose -p attesta-local ps` and `docker compose -p attesta-local logs --tail 50 api`. Redact private data before sharing diagnostics. Check port availability and Docker disk space. Avoid deleting volumes or generating replacement keys as a troubleshooting shortcut.

## Reliability and release checks

Run these commands from the source checkout with Attesta installed. The scale profiles
create disposable SQLite state and synthetic inputs. Reserve at least 2 GB of free space
for the history profile. Keep the computer awake during a soak.

```sh
python scripts/check_scale.py history --count 1000000
python scripts/check_scale.py files --count 1000000
python scripts/check_endurance.py --nodes 10 --seconds 259200
```

History bulk-inserts signed synthetic records and performs full ledger verification.
It measures verification, not production ingestion throughput. The files profile creates
partitions of up to 5,000 small files sequentially, captures each partition twice and
checks one controlled change per partition. The normal entry limit still applies.
CI uses small scale samples, a 100,000-asset recovery drill and three synchronized
waves of 100 HTTP requests on a five-host disposable Compose demo. This is API load
with a shared demo account. It does not measure browser rendering or independent logins.
The upgrade test simulates an interrupted SQLite schema transaction. For image and
PostgreSQL recovery, follow the backup and rollback instructions above.

### Offline signing

Build from a clean checkout in a dedicated installed environment. Use a private release
key outside the repository, separate from all evidence keys. Run init only once.
Back up the key securely. Publish the printed public hex through a trusted channel.

```sh
python scripts/release_proof.py init --key ~/.attesta-release/signing.key
python scripts/build_release.py
python scripts/release_proof.py inventory
python scripts/release_proof.py sign --key ~/.attesta-release/signing.key
python scripts/release_proof.py verify --public TRUSTED_PUBLIC_HEX
```

Distribute the ZIP, .cdx.json and .sig together. To check a download, use a trusted
installation of the verifier with `verify --bundle PATH_TO_ZIP --public TRUSTED_PUBLIC_HEX`.
The signature covers the ZIP and the adjacent inventory. Move previous signed sets out
of dist before rebuilding. The CycloneDX inventory covers the installed Python environment
and frontend lockfile, including development packages. It excludes OS and image layers.
CI compares two builds from identical inputs and tests signatures with a disposable key.
CI previews are unsigned. They are not publisher-authenticated releases.

## Local Python installation

Run `python3 scripts/start.py local` as a regular user with Python venv support. Install Node.js 22.12+ with npm beforehand for the web dashboard. Without npm use the CLI. This installation keeps packages in a dedicated environment. On Linux and macOS run

```sh
source ~/.attesta-local/venv/bin/activate
cd ~/.attesta-local/state
attesta check
attesta dashboard
```

On Windows PowerShell use

```powershell
Set-Location "$HOME\.attesta-local\state"
& ..\venv\Scripts\attesta.exe check
& ..\venv\Scripts\attesta.exe dashboard
```

Open the printed loopback address. Read `.attesta_admin.key` from the state directory privately. Stop with Ctrl+C. Use `attesta console` for a terminal session. For synthetic data, start in a separate empty private directory with no configured database or identity overrides and run `attesta demo --once`, then `attesta dashboard`. CLI paths default to the current working directory. Do not mix environments or share secrets.

To repair the local install, stop the dashboard and rerun local from the checkout. Back up state and the separate quarantine directory before any changes. To retire the install, deactivate the environment and archive the private state before removing the virtual environment. Never delete the only copy of a vault key.
