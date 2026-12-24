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
