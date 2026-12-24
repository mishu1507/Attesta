# One demo in two interfaces

[Watch the captioned walkthrough](attesta-tour.mp4). It uses synthetic data. No external API key is needed.

## Install locally

Start from a clone of [Attesta](https://github.com/mishu1507/Attesta) with Python 3.11+.
Install Node.js 22.12+ and npm before setup for the dashboard. Without npm the installer
sets up the CLI alone. The first install downloads dependencies. Use a fresh private demo
directory with no ATTESTA_ overrides or .env file. Keep the directory separate from production.

### Windows PowerShell

```powershell
py -3 scripts/start.py local
$env:Path = "$HOME\.attesta-local\venv\Scripts;$env:Path"
New-Item -ItemType Directory -Path "$HOME\attesta-tour" -ErrorAction Stop | Set-Location
```

### Linux or macOS

```sh
python3 scripts/start.py local
source ~/.attesta-local/venv/bin/activate
mkdir -m 700 ~/attesta-tour && cd ~/attesta-tour
```

Stop if the folder already exists. Use a fresh name instead.

## Run a server drill

[Watch the repair](server-demo.mp4). From the repository root, use the Python interpreter
in the installed environment. On Windows run
`& "$HOME\.attesta-local\venv\Scripts\python.exe" scripts/server_demo.py`.
On Linux or macOS run `~/.attesta-local/venv/bin/python scripts/server_demo.py`.
The script uses a temporary folder, private ledger and loopback HTTP listener.
It cleans up its own files when it finishes. It needs no credentials.

The demo authorizes one file restore inside that folder. It deliberately clears
the test site's cache policy and confirms the header is missing before the repair.
It then checks the HTTP response again. This server reads the setting on each request.
Other applications may require a separate reload.

To see how the recovery steps fit together, here are the equivalent commands for a
test directory named config. Review the baseline first. Replace each uppercase ID with
the value printed by the preceding step. Only apply a plan you have reviewed.

```sh
attesta integrity baseline config
attesta integrity approve BASELINE_ID --yes
attesta recovery backup BASELINE_ID cache.conf
# After a change
attesta integrity check BASELINE_ID
attesta recovery plan BACKUP_ID
attesta recovery apply PLAN_ID --yes
attesta integrity check BASELINE_ID
```

The file monitor reports a changed file separately from its scheduled full scan.
The demo itself removes its own harmless marker. The two Livewire verdicts at
the end come from example data in rules/fixtures. No dependency upgrade occurs.

## Terminal

```sh
attesta --help
attesta demo --once
attesta status
attesta report --state exposed --format csv --output exposed.csv
attesta console
```

The demo loads five fictional hosts. Expect two exposed results and one unknown.
Unknown means there is insufficient evidence. Enter `exposed`, `unknown`, or `doctor`
in the interactive console. Enter `exit` to return to the shell.
For automation, run `attesta --no-banner status --json`.
Use a new report filename on each export.

## Web dashboard

From that same folder, run `attesta dashboard`. Open [the local dashboard](http://127.0.0.1:8080/).
Sign in as **admin**. Privately read the generated password in a second terminal with
`Get-Content "$HOME\attesta-tour\.attesta_admin.key"` on Windows or
`cat ~/attesta-tour/.attesta_admin.key` on macOS and Linux. Never post that value.

1. In **Overview**, confirm five registered assets and a verified ledger.
2. Open **Reports** and set **Verdict** to **Exposed**. Keep the latest scope.
3. Choose **Export CSV** and compare the two rows with exposed.csv from the terminal.
4. Return to the first terminal and press Ctrl+C to stop the dashboard.

## Already running the Docker demo?

Use its own CLI with `docker compose -p attesta-demo exec api attesta status`.
Follow the [Docker sign-in instructions](../README.md#try-five-synthetic-servers).
Local and Docker installs have separate storage. Only run one dashboard on port 8080 at a time.
