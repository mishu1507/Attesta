

Project pitch by Aditi | November 2026 | 

## The one-line pitch

this project takes a new security advisory, works out whether your servers and repos are exposed, guides the fix, then **proves the vulnerability is closed on every host**, with tamper-evident evidence you can hand to a client or auditor.

## The problem, in plain English

A big vulnerability drops: a Laravel or Livewire remote code execution bug, an nginx protocol flaw. Every team with servers now has to answer four questions, fast:

1. Am I affected, and where?
2. What exactly do I change?
3. Did the fix work on every machine?
4. Can I prove it to a client or auditor?

Today that is done by hand: grep lockfiles, SSH into boxes, write a runbook, tick things off in a spreadsheet. It breaks in four predictable ways:

- **Fixes that are config changes are invisible.** Many advisories say "disable this module" or "block this protocol". Version-based scanners cannot see that.
- **"Patched" is assumed, not verified.** Nobody re-checks after the change, and the next deploy or package upgrade quietly undoes the fix.
- **Patching does not remove a backdoor that landed earlier.** Nobody checks whether a host was hit during the window it was exposed.
- **Evidence is screenshots and spreadsheets.** When a client asks "were you affected by X?", the honest answer is "we think not".

## Who it is for

**Primary users:** small dev shops, agencies, freelancers and startups that run many client servers and repos and have no dedicated security team.

**Non-technical stakeholders it serves:** client managers who need a straight answer, founders who need to show diligence, and auditors who need evidence they can check.

## What this does

this runs a loop with seven stages.

| Stage | Name | What happens |
| --- | --- | --- |
| 0 | Feed sync | Pulls fresh advisories from many sources and flags the ones that match your inventory |
| 1 | Intake | An advisory comes in, automatically or pasted by hand |
| 2 | Rule | An LLM drafts a machine-checkable exposure rule, a human approves it |
| 3 | Scan | Read-only collection of package, config and service state from hosts and repos |
| 4 | Verdict | Each host gets a proven state, with reasons and raw evidence |
| 5 | Remediate | Generated runbook with rollback, canary host first |
| 6 | Verify | Re-check after the fix, safely and non-destructively |
| 7 | Evidence and monitoring | Signed evidence pack, scheduled re-verification, drift alerts |

## The five things that set it apart

1. **Verified, not assumed.** Every finding ends in a proven state. "Unknown" is a first-class result and is never silently treated as safe.
2. **Exposure window and compromise sweep.** this  records when each host was exposed, then checks for signs of compromise during that window. This is the malware analysis angle: patching closes the door, but it does not tell you whether someone already walked through.
3. **Drift detection.** Fixes get undone. this re-verifies on a schedule and alerts when a closed vulnerability reopens.
4. **Tested rules.** Every rule ships with a vulnerable fixture and a fixed fixture. A rule that fails its own tests cannot be approved.
5. **Signed, portable evidence.** Tamper-evident records that export to standards other tools already read (OpenVEX, CSAF).

## Full functionality

### A. Feed and intelligence

- Multi-source sync: NVD, CVE List V5, OSV.dev, GitHub Advisory Database, distro security trackers, vendor advisories
- Alias graph that merges one bug seen as a CVE, a GHSA, an OSV ID and a distro notice into a single finding
- CISA KEV and EPSS enrichment to decide what to fix first, with KEV due dates usable as an SLA clock
- Feed freshness dashboard so stale or failed sources are always visible
- Watchlist: a new advisory matching your inventory triggers an alert and a draft rule automatically

### B. Rule engine

- YAML rule format with versioning and signing
- LLM drafter that cites the exact advisory sentences behind each condition and gives a confidence score
- Built-in rule tests with a vulnerable fixture and a fixed fixture, plus dry-run before approval
- Human approval workflow with a named approver and timestamp

### C. Discovery and inventory

- Agentless SSH collection, with an optional lightweight agent later
- Ingestion of SBOMs (CycloneDX, SPDX), lockfiles and container images
- Tagging by client, environment and owner

### D. Verdict engine

Every host and component gets one of six states:

- **Exposed:** vulnerable and reachable
- **Patched:** upgraded to a fixed version
- **Backport-patched:** fixed by the distro without a version bump
- **Mitigated by config:** a configuration change closes the issue
- **Not applicable:** the vulnerable component or condition is absent
- **Unknown:** not enough evidence, never treated as safe

Each verdict carries its reasons and raw evidence. For app dependencies there is a reachability check (is the vulnerable function actually used?). Compensating controls are recorded with an owner and an expiry date.

### E. Remediation

- Per-OS and per-environment runbooks with rollback steps and change windows
- Canary host first, then the rest
- Optional approved push through Ansible, off by default
- Ticket creation (GitHub Issues, Jira) and a post-fix service health check

### F. Verification

- Config proof: effective configuration, loaded modules, kernel parameters
- Safe, non-destructive probes and an external reachability check
- Scheduled re-verification with drift alerts
- Compromise sweep over the exposure window: suspicious files, processes, outbound connections, new accounts and persistence

### G. Evidence and governance

- Hash-chained ledger and signed attestations
- OpenVEX and CSAF export, so findings plug into tools like DevGuard
- Mapping to ISO 27001 (technical vulnerability management), SOC 2 and NIS2 vulnerability handling expectations (mappings to be checked against the current texts before use)
- Risk acceptance records with an owner and an expiry date
- Read-only auditor view and an auto-generated client one-pager: "Were we affected by X? Here is the proof."
- Metrics: time to remediate, percentage verified, open exposure by client

### H. AI layer

- Advisory extraction, runbook drafting and plain-English client summaries
- Natural-language queries such as "which hosts still expose the nginx issue?"
- Evaluation harness that scores extraction accuracy against human-approved rules

### I. Platform

- CLI, REST API, GitHub Action and Slack alerts
- Multi-tenant mode with role-based access, and an air-gapped mode

## How it compares to existing tools

A lot of this space is already served, and the project does not pretend otherwise. It reuses what works and focuses on the gap.

| Tool type | Examples | What it does well | What this adds |
| --- | --- | --- | --- |
| Package and image scanners | Trivy, OSV-Scanner | Version matching, and Trivy already uses distro advisories to handle backports | Config-state checks, post-fix verification, evidence |
| Host monitoring | Wazuh | Continuous inventory and vulnerability detection | Per-advisory verdicts with proof, exposure window, signed evidence |
| Hardening audits | Lynis, OpenSCAP, CIS benchmarks | Checking a host against a general best-practice checklist | Answers one question: is this specific vulnerability closed? |
| Detection templates | Nuclei and AI template generators | Finding exposed assets over the network | Host-level config proof and the fix-to-evidence loop |
| VEX tooling | DevGuard, VEX Studio | Exploitability statements and justifications for software components | Server and config-level verification feeding those statements |

Short version: Lynis audits a server against a checklist. this project  proves a specific vulnerability is closed.

## Technical architecture

**Components**

- **Feed service:** scheduled incremental sync, per-source markers, timestamped snapshots
- **Rule service:** schema validation, fixture tests, approval workflow
- **Collector:** read-only SSH and repo scanners returning structured facts
- **Verdict engine:** deterministic evaluation of rules against facts (no LLM involved)
- **Runbook generator:** templates plus LLM drafting, human reviewed
- **Evidence service:** hash-chained ledger, signing, report and VEX export
- **API and dashboard**

**Suggested stack:** Python and FastAPI, SQLite first then Postgres, Paramiko or Ansible for SSH, YAML for rules, a simple React dashboard, containers for sandboxed checks.

**Core data model:** Advisory, Rule, Asset, ScanRun, Verdict, Approval, EvidenceRecord.

**Example rule (shape only):**

```yaml
id: example-advisory
applies_to: {os: [ubuntu-22.04, ubuntu-24.04], package: nginx}
exposed_if:
  - version_below_fixed: true
  - config_contains: "<risky directive>"
mitigated_if:
  - config_absent: "<risky directive>"
  - module_blacklisted: "<module>"
verify:
  - type: config_check
  - type: safe_probe
tests:
  vulnerable_fixture: fixtures/vuln/
  fixed_fixture: fixtures/fixed/
```

**Evidence integrity:** each evidence record stores the hash of the previous one, so any later edit breaks the chain and is detectable. Records are signed and carry the snapshot of feed data they were judged against.

## Data sources and API keys

- **NVD API 2.0:** free key, raises the rate limit from 5 to 50 requests per 30 seconds
- **CVE List V5:** synced through git
- **OSV.dev:** no key needed
- **GitHub Advisory Database:** GitHub token for rate limits, credit GitHub (CC BY 4.0) when publishing derived data
- **CISA KEV and FIRST EPSS:** free, no key
- **Distro trackers and vendor advisories:** Ubuntu, Debian, Red Hat, nginx, Laravel and Livewire release notes (verify exact endpoints when building)

Sync is incremental by modified date. Keys live in environment variables or a secrets manager and are never committed.

## Where AI is used, and where it is not

**AI does:** extract structured conditions from advisory prose (where config mitigations hide), draft runbooks, write client summaries, answer natural-language queries.

**AI does not:** decide verdicts. Verdicts come from a deterministic engine running approved rules against collected facts.

**Guardrails:**

- Advisory text is treated as untrusted input, since a malicious page can carry prompt injection
- The extractor outputs only schema-validated data, never free-form commands
- Every drafted rule cites its source sentences and needs a named human approval
- An evaluation harness measures accuracy over time

This also gives the project its governance story: AI assists, humans approve, and everything is logged.

## Security of the tool itself

- Read-only by default, no auto-remediation unless explicitly enabled
- Verification uses an allowlist of read-only check types, so rules cannot run arbitrary shell
- Short-lived SSH access, secrets never logged or written into evidence
- Role-based access and an audit log of every approval and change

## Demo scenario

An example run, using the kind of work already done by hand:

1. A new nginx advisory is published. Feed sync matches it to the inventory and raises an alert.
2. The LLM drafts a rule and cites the advisory sentences behind each condition. A human reviews and approves it after the fixture tests pass.
3. A scan of five hosts returns: two exposed, one backport-patched, one mitigated by config, one unknown.
4. The unknown host is investigated instead of being ignored.
5. A runbook is generated for each OS version. The fix goes to a canary host, then the rest.
6. Verification re-checks every host. Two minutes later a deploy reverts one host and drift detection reopens the finding.
7. The compromise sweep covers each host's exposure window.
8. Evidence pack exported: signed PDF for the client, OpenVEX for tooling.

A Laravel and Livewire advisory runs the same loop on the application side, with lockfile and reachability checks instead of server config.

## Build plan

**Tier 1, the core demo:** feed sync, rule format with fixtures, SSH collector, verdict engine with "unknown", nginx and Laravel/Livewire rules, post-fix verification, evidence PDF.

**Tier 2, what makes it stand out:** LLM drafter with citations, exposure window and compromise sweep, drift re-verification, OpenVEX export, hash-chained ledger.

**Tier 3, stretch:** agent mode, ticketing integration, natural-language queries, multi-tenant, community rule packs.

Indicative order: feeds and rule format first, then collector and verdicts, then verification and evidence, then the AI drafter, then the compromise sweep and drift. Tier 1 plus the compromise sweep and drift detection is already a strong, finishable project.

## How success is measured

- Rule extraction accuracy against human-approved rules
- False positive and false negative rate on the fixture tests
- Time from advisory published to verified evidence
- Whether the tool reproduces the manual nginx and Laravel/Livewire work end to end
- Zero verdicts of "safe" without evidence

## Risks and limits

- **Config checks are per-product work.** Start with nginx and PHP and resist adding more early.
- **LLM extraction will sometimes be wrong.** That is why a human approves every rule and the engine is deterministic.
- **It cannot find unknown zero-days.** It covers published vulnerabilities and tells you how fresh its data is.
- **Evidence is not legal proof.** It is strong technical evidence, so call it that.

## Future directions

Lightweight agent for continuous monitoring, ticketing and chat integrations, multi-tenant client portal, community-contributed rule packs, support for more products and operating systems.
