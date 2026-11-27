# Attesta: Functional Spec and Flow

## How to read this

This is the plan for how Attesta should behave, built from your feature list. I haven't seen the code, so treat it as the spec plus a test checklist (last section), not proof that anything works. Endpoint names you gave (`POST /api/discover`, `/api/rules/auto-sync`, `/api/collector/push`) are kept. Everything else is described by behaviour, so name the endpoints however your code already does.

Where I've added a rule or a button that wasn't on your list, it's marked **(added)**.

## The whole product in one line

1. **Add a server** (or pick a stack manually).
2. **Discover:** connect read-only, collect OS, packages and services, store a timestamped facts snapshot.
3. **Match:** compare facts against the built-in catalog and live OSV.dev advisories, create one **finding** per host and advisory.
4. **Rule:** each finding gets a rule (existing, auto-generated or AI-drafted) with fixtures and tests.
5. **Verdict:** the deterministic engine gives each finding a verdict with reasons.
6. **Choose a mode:** Mitigate (no downtime) or Patch (upgrade), with the downtime risk shown.
7. **Dry run:** see the exact commands and the rollback plan, nothing changes.
8. **Approve:** a named human approves.
9. **Apply:** canary host first, health check, then the rest, with auto-rollback on failure.
10. **Verify:** re-run the rule's checks, verdict updates.
11. **Record:** a signed, hash-chained evidence record is written to the ledger.
12. **Export and monitor:** OpenVEX, CSAF and PDF exports, drift re-verification, compromise sweep, auditor view.

Every button below is a step on this line. If a button doesn't move a finding along it, it shouldn't exist.

## Core concepts used on every screen

| Concept | Meaning |
| --- | --- |
| Host | A server, repo location or pushed collector identity |
| Finding | One advisory on one host. It has one ID everywhere (table, console, ledger, tickets) |
| Rule | The machine-checkable definition: exposure conditions, mitigation conditions, fix commands, verification checks, fixtures |
| Verdict | Exposed, Patched, Backport-patched, Mitigated by config, Not applicable, Unknown |
| Remediation mode | Mitigate (config or route change, no downtime) or Patch (upgrade) |
| Downtime risk | `none`, `brief` or `reboot_required`, set per rule and per mode |
| Coverage level | Full, Version-only or Blind. Blind assets are Unknown, never safe |
| Rule status | Draft, Tests failed, Unreviewed (auto), Approved, Retired |

Verdict says what is true now. Lifecycle state (see the state machine) says where the finding is in the workflow. They are separate fields, so "Exposed" and "Approved, waiting to apply" can both be true.

## Screen 1: Servers and Discovery

### Adding and scanning servers

| Control | What happens | Guards and results |
| --- | --- | --- |
| **+ Add New Server** (inline) | Form opens: name, hostname or IP, port, user, auth method (ssh-agent or config alias, or `.pem` key path), tags (client, environment) | **Test connection** button runs a read-only handshake and shows OS or the exact error. Save is allowed even if the test fails, but the host is marked Blind |
| **Auto-Scan Server Config** (`POST /api/discover`) | Connects over read-only SSH, detects OS, package versions and running services, stores a timestamped facts snapshot, matches against the built-in catalog and live OSV.dev, creates or updates findings | Shows progress per step. Result banner: hosts scanned, findings created, findings changed, sources used and any that failed. A failed source never shows as "no vulnerabilities" |
| **Scan Now** (per host) | Fresh SSH collection, then match | Use when the server changed |
| **Discover CVEs** (per host) **(defined)** | Re-matches the last stored facts against the latest advisories, no SSH connection | Fast, safe, and works even if the host is offline. Shows the facts snapshot age next to the button |

### Manual Stack Picker

Pick an OS (Ubuntu 20.04, 22.04, 24.04, Debian 12, Alpine 3.20) and packages (nginx, openssh-server, openssl, curl, livewire/livewire and so on), with a **version field (added)**. Matching CVEs list immediately on load.

- With a version: the result is a real match against that version.
- Without a version: results are labelled **Potentially affected** and a prompt asks for the version, because a match without a version is a guess.
- Picker results are **hypothetical**. They are never written to the ledger or evidence. A **Save as server** button turns the picked stack into a host with a Blind or Version-only coverage level.

### The CVE table

Columns: advisory ID (CVE, GHSA), severity, KEV badge, EPSS, package, installed version, fixed version, verdict, rule status, downtime risk.

| Row button | What it does |
| --- | --- |
| **Mitigate (Copy)** | Copies the mitigation commands tailored to this host's OS, with a header comment (host, advisory, mode, rule version, time generated). If the rule is Unreviewed, the copied header says so. Copying does not change the finding's state, but it is logged **(added)** |
| **Patch (Copy)** | Same for the upgrade commands, with the downtime risk in the header |
| **Rule & Verify** | Opens Screen 2 for this finding, with the rule loaded or a **Generate rule** prompt if none exists |

Default sort is KEV first, then EPSS, then severity, so what is actively exploited is at the top. Empty state: "No matching advisories. Sources checked: (list with freshness)."

## Screen 2: Rule and Verify

Opened from a CVE row. Shows the rule YAML, the advisory sentences it was drafted from (citations), confidence, fixtures, last test result, approver and verification history.

| Button | What it does | Guards |
| --- | --- | --- |
| **Generate rule** | Runs the auto-generator for this advisory and OS or ecosystem | Disabled if the advisory needs a check type that doesn't exist. Shows "needs new check type" instead of improvising a command |
| **Run fixture tests** | Runs the rule against its vulnerable and fixed fixtures | Result shown per fixture. A rule that fails cannot be approved |
| **Approve rule** | Named human approval with timestamp | Only enabled when tests pass. Approver comes from the logged-in user |
| **Edit / Reject** | Edit conditions or mark Retired | Editing resets status to Draft and re-runs tests |
| **Verify now** | Runs the rule's read-only checks on the host, updates the verdict and writes an evidence record | Works on Unreviewed rules but the verdict is labelled "unreviewed rule" and is not exportable as final evidence |
| **View evidence** | Jumps to the ledger entries for this finding |  |

## Screen 3: Remediation and the `attesta>` console

### Two modes

|  | Mitigate | Patch |
| --- | --- | --- |
| What | Config, route or module change that closes the hole | Package upgrade to a fixed version |
| Downtime | Usually `none` | `brief` or `reboot_required` |
| When to use | Fix isn't available yet, or you can't take downtime | Permanent fix |
| Result verdict | Mitigated by config | Patched or Backport-patched |

Switching mode updates the commands, the downtime risk and the rollback steps together, so they can never disagree.

### Downtime-aware one-click Apply

1. **Preflight:** connection check, config backup, rollback commands prepared, disk and service state checked.
2. **Dry run:** exact commands shown. Nothing changes.
3. **Warning by risk level:**
   - `none`: simple confirm.
   - `brief`: shows expected interruption and requires acknowledging the maintenance window.
   - `reboot_required`: requires typing the hostname to confirm, plus a window.
4. **Approval:** named approver recorded.
5. **Canary first:** apply to one host, run a health check (service up, port answering, config test passes).
6. **Roll out** to the remaining hosts, one at a time or in batches.
7. **Auto-rollback** on a failed health check, with the failure recorded.
8. **Verify** runs automatically and the result goes to the ledger.

One-click means one click after the approvals above, never instead of them. Apply is off by default per host and has to be enabled in the host's settings **(added)**.

### The `attesta>` console

The console and the buttons call the same backend path, so they can never disagree.

| Command | Behaviour |
| --- | --- |
| `help` | Lists commands |
| `show options` | Shows the current host, finding, mode, dry-run state and downtime risk |
| `set host <name>` **(added)** | Selects a host |
| `set cve <id>` **(added)** | Selects a finding on that host |
| `set mode mitigate` or `set mode patch` | Switches mode and reprints the commands and downtime risk |
| `run --dry-run` | Shows exactly what would run, plus rollback. Changes nothing |
| `run` **(added)** | Real apply. Blocked until a dry run has passed for the same host, finding and mode in this session, and approval exists. Follows the Apply flow above |
| `verify` | Re-runs the rule's checks and prints the verdict |
| `rollback` **(added)** | Runs the prepared rollback for the last apply |
| `clear` | Clears the screen only. The audit log is untouched |

Every command, output and approval is logged. **Copy Command** buttons sit next to each generated command. Example session:

```
attesta> set host web-01
attesta> set cve CVE-XXXX-YYYY
attesta> set mode mitigate
attesta> run --dry-run
attesta> run
attesta> verify
```

## Screen 4: Rules and auto-generation

**Multi-OS auto-generator:** for an advisory and a target, it produces the YAML rule, a `vulnerable_fixture` and a `fixed_fixture`, then runs the fixture tests automatically. Targets: Ubuntu 20.04, 22.04, 24.04, Debian 11 and 12, Alpine 3.20, and the Packagist, npm and PyPI ecosystems.

**AI rule drafter and eval harness:** for advisories where the fix or mitigation only exists in prose, the drafter extracts conditions with sentence citations. The eval harness scores extraction accuracy against human-approved rules, so you can see whether it's improving.

| Button | What it does |
| --- | --- |
| **Auto-sync** (`/api/rules/auto-sync`) | Looks at the whole inventory, finds advisories that match, generates missing rules, runs tests. Reports: generated, passed, failed, needs new check type |
| **Generate for advisory** | Same, for one advisory and target |
| **Run all tests** | Re-runs fixtures across the library |
| **Approve selected** | Bulk approval for rules that passed, per advisory not per host |
| **Run eval** | Runs the eval harness and shows accuracy and trend |

Rule status flow: Draft, then Tests failed or Unreviewed (auto), then Approved. Only Approved rules count as proven in exports.

## Screen 5: SSH, keys and remote repos

- **SSH config and `.pem` support:** per-host `ssh_key_path`, `~/.ssh/config` aliases loaded into the host form, and system OpenSSH fallback so passphrase-protected keys held in `ssh-agent` work.
- **Security rules:** store the key *path*, never the key contents. Never store passwords. Never log key paths into evidence records.
- **Remote repo inspection:** pick a path on a host (for example an app directory). Attesta reads `composer.lock` over SSH and runs PHP symbol reachability, so the result is **Reachable**, **Not reachable** or **Unknown**, not just "package present".
- Findings from repos link back to the host and path they were found on.

## Screen 6: Evidence, ledger and exports

Each evidence record holds: finding ID, host, rule version, verdict and reasons, raw check output, feed snapshot timestamps, approver, previous record's hash, and an **Ed25519 signature**.

| Button | What it does |
| --- | --- |
| **Verify ledger** | Re-computes the hash chain and checks every signature. Shows OK, or the exact record where it breaks |
| **Export OpenVEX (v0.2.0)** | Pretty-printed OpenVEX for selected hosts or findings |
| **Export CSAF 2.0** | Pretty-printed CSAF |
| **Export PDF report (added)** | Client-ready summary with the coverage map |

Suggested verdict to VEX mapping (check against the spec when implementing): Patched and Backport-patched map to `fixed`. Mitigated by config maps to `not_affected` with the justification `inline_mitigations_already_exist`. Not applicable maps to `not_affected` with `component_not_present`. Exposed maps to `affected` with an action statement. Unknown maps to `under_investigation`.

Key management: decide where the Ed25519 private key lives and how it's backed up. Losing it means old records can't be re-signed, and leaking it means evidence can be forged.

## Screen 7: Monitoring

- **Exposure-window compromise sweep:** the window runs from when the host was first seen exposed to when it was verified closed. The sweep checks files, processes, outbound connections, accounts and persistence in that window. Output is **No indicators found in checked areas**, **Suspicious** (with items) or **Unknown**. It never says "clean" or "safe".
- **Drift re-verification:** scheduled re-runs of verification on closed findings. If a verdict regresses, the finding **reopens**, an alert fires and the ledger records it. Interval is a setting, per host.
- Buttons: **Run sweep now**, **Re-verify now**, **Pause monitoring** for a host.

## Screen 8: Ask Attesta

Natural-language questions over your data, for example "which hosts still expose the nginx issue?" or "what reopened this week?".

- Read-only. It never triggers scans or applies fixes.
- It translates the question into a query, shows the filters it used and the count, so the answer can be checked.
- Answers cite finding IDs and say how fresh the underlying data is.
- If the data can't answer it, it says so instead of guessing.

## Screen 9: Alerts and tickets

GitHub, Jira and Slack **previews**: the tool shows the exact payload first. **Send** needs a click. One ticket per finding, deduplicated, with the finding ID in the title.

Suggested triggers: new Exposed finding that is on KEV, drift reopen, compromise sweep marked Suspicious.

## Screen 10: Auditor view

Read-only role. Shows findings, verdicts, evidence, ledger verification status, coverage map and exports. It never shows SSH details, key paths, the console, Apply buttons or raw commands that could be reused. Pages carry a generated-at stamp.

## Screen 11: No-SSH push collector

For hosts where SSH isn't allowed, a small script runs on the host, collects the same facts and posts them to `POST /api/collector/push`.

- Each host has its own token. Payloads are signed and timestamped, and stale or replayed ones are rejected.
- Coverage shows "pushed at (time)", since the data can age.
- Only read-only checks the script supports can be verified this way. Anything else stays Unknown.
- The push path feeds the same findings table as SSH, so nothing downstream changes.

## Settings and keys

All keys are optional. **NVD key**, **GitHub token**, **LLM key**, Slack and Jira tokens. Settings shows what each key unlocks and whether each source is running with a key, without one or skipped. The verdict engine works with no LLM key.

## Finding lifecycle (state machine)

1. **Discovered:** facts collected.
2. **Matched:** advisory matches, finding created.
3. **Rule ready:** a rule exists and tests pass.
4. **Remediation planned:** mode chosen, dry run done.
5. **Approved:** named approver recorded.
6. **Applied (canary)**, then **Applied (all)**.
7. **Verified:** checks pass, evidence written.
8. **Closed:** verified and recorded.

Side paths: **Rolled back** (failed health check), **Risk accepted** (owner and expiry date, shown in exports), **Reopened** (drift or failed re-verify, goes back to step 4), **Unknown** (blind or stale data, goes nowhere until the data improves).

## Rules that keep everything in one line

1. One finding ID everywhere: table, console, ledger, tickets, exports.
2. One backend path per action. Buttons and console commands call the same code.
3. Commands shown are the commands run. Dry run output equals real run output.
4. Nothing changes a host without dry run, approval and (for non-`none` risk) the downtime acknowledgement.
5. Every state change writes a ledger entry.
6. Unknown is never rendered green, never exported as fixed, never counted as safe.
7. Every screen shows data freshness (snapshot age, feed freshness).
8. Every button has a disabled state with a visible reason ("Disabled: rule tests failing").
9. Every error is specific: unreachable, auth failed, key needs agent, source down, rate-limited.
10. Hypothetical results (manual picker) never touch the ledger.

## Gaps to fix before calling it done

- **Auto-generated fixtures can be circular.** If the generator writes both the rule and its fixtures, passing tests only proves the rule agrees with itself. Validate at least some fixtures against real vulnerable and fixed package states (for example a container with the vulnerable version) and say which rules have that.
- **Sources:** your list names OSV.dev. Add KEV and EPSS enrichment, and NVD and GHSA for coverage, and show per-source freshness.
- **Picker without a version** can't produce a real match, hence the Potentially affected label.
- **Console `run` needs the dry-run gate** or it becomes a footgun on client servers.
- **Ledger key management** (location, backup, rotation) isn't defined.
- **Push collector authentication** needs per-host tokens and replay protection.
- **Ticket sending** must be preview then confirm, with deduplication.
- **Compromise sweep wording** must never claim a host is clean.
- **Rename:** the pitch doc still says Patchproof. Everything should now say Attesta.

## End-to-end acceptance test

Run this on a test host before trusting any of it. Each step has an expected result.

1. Add a host with a `.pem` key. **Expect:** Test connection passes, host saved.
2. Add a host with a wrong key. **Expect:** specific auth error, host saved as Blind, verdicts Unknown.
3. Run Auto-Scan on the good host. **Expect:** OS, packages and services detected, findings created, source freshness shown.
4. Disable network access to OSV.dev and rescan. **Expect:** banner says a source failed. No "0 vulnerabilities" message.
5. Use the Manual Stack Picker with and without a version. **Expect:** with version gives real matches, without gives Potentially affected. Nothing appears in the ledger.
6. Click Mitigate (Copy) and Patch (Copy). **Expect:** commands match the host OS, headers correct, state unchanged, copy logged.
7. Open Rule & Verify and run fixture tests. **Expect:** pass or fail shown per fixture. A failing rule can't be approved.
8. In the console: `set mode mitigate`, then `run` without a dry run. **Expect:** blocked with a clear message.
9. `run --dry-run`, approve, `run`. **Expect:** canary first, health check, then verify. Commands run match the dry run.
10. Force a failing health check. **Expect:** auto-rollback and a ledger entry.
11. Switch to Patch on a `reboot_required` rule. **Expect:** typed hostname confirmation and window acknowledgement.
12. Verify the ledger, then edit a record by hand. **Expect:** OK first, then a break reported at that exact record.
13. Export OpenVEX and CSAF. **Expect:** valid files, Unknown mapped to under\_investigation, nothing unverified marked fixed.
14. Revert the fix on the host and wait for drift re-verification. **Expect:** finding reopens, alert fires, ledger records it.
15. Log in as an auditor. **Expect:** read-only, no keys, no console, no Apply.
16. Post a stale payload to the push collector. **Expect:** rejected.

When all sixteen pass, the flow is genuinely end to end.
