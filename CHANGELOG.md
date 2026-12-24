# Changes

## Unreleased

- Added batch enrollment and report imports, fleet group moves and automation health checks.
- Added isolated SQLite recovery, capacity and fleet endurance tests, including an offline low-memory CI run.

- Added recurring worker status and signed daily and weekly protection summaries.
- Added server enrollment, revocation, signed group policies, offline reports and an optional mutual-TLS listener.
- Added the Fleet dashboard with history, freshness checks, environment filters and JSON export.

- Added recurring local protection cycles, maintenance windows, persistent alert deduplication, desktop notification preferences and rolling summaries.
- Added guided recovery, expiring false-positive reviews, scan budgets and an offline YARA catalogue with two additional heuristics.

- Expanded the default Linux profile from 47 to 59 checks and added local SHA-256 matching to scans and monitoring.
- Added pass rate, coverage, comparable run history, filters, JSON export, evidence timeline and read-only quarantine review.

- Added guided setup, isolated Compose demo and local virtual environment installation.
- Added dashboard serving for UI-enabled wheels, check alias and non-interactive demo seeding.
- Added Compose repair, upgrade, application image rollback and volume-preserving uninstall.
- Added Apache 2.0 licensing, onboarding documentation and contribution guidance.
- Earlier development signing material is revoked. See the [migration guide](docs/manual.md#required-action-for-older-installations).
