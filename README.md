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

## Quick Install

### Option 1: Clone From GitHub (Recommended)
```bash
git clone https://github.com/mishu1507/Attesta.git
cd Attesta
chmod +x scripts/install.sh scripts/setup-readonly-ssh.sh
./scripts/install.sh
```
- **With Docker Compose:** Starts PostgreSQL, Redis, FastAPI (`:8000`), and the React UI (`:8080`).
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
*(Or build an offline self-contained bundle locally with `python scripts/build_release.py` → `dist/attesta-bundle.zip`.)*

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
