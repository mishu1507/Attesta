import { useEffect, useState } from "react";

interface Asset {
  id: string;
  name: string;
  asset_type: string;
  os_id: string | null;
  client_tag: string;
  is_canary: boolean;
}

interface Verdict {
  id: string;
  asset_id: string;
  rule_id: string;
  state: string;
  reasons: string[];
  raw_facts: Record<string, unknown>;
  drift_reopened: boolean;
  created_at: string;
}

interface RuleItem {
  id: string;
  rule_id: string;
  version: number;
  fixture_passed: boolean;
  approved: boolean;
  drafted_by_ai: boolean;
  confidence: number | null;
}

interface RunbookTarget {
  asset_name: string;
  is_canary: boolean;
  os_id: string;
  steps: string[];
  rollback: string[];
  health_check: string;
  downtime_risk: string;
  downtime_warning: string;
  zero_downtime_alternative?: string | null;
}

interface Runbook {
  rule_id: string;
  highest_downtime_risk: string;
  targets: RunbookTarget[];
}

interface EvidenceItem {
  sequence: number;
  event_type: string;
  subject_id: string;
  record_hash: string;
  prev_hash: string;
  created_at: string;
}

interface ChainStatus {
  valid: boolean;
  total_records: number;
  reason?: string;
}

type Tab = "verdicts" | "rules" | "remediate" | "assets" | "evidence";

const STATE_STYLES: Record<string, { bg: string; color: string; label: string }> = {
  exposed: { bg: "#7f1d1d", color: "#fecaca", label: "Exposed" },
  patched: { bg: "#14532d", color: "#bbf7d0", label: "Patched" },
  backport_patched: { bg: "#14532d", color: "#bbf7d0", label: "Backport Patched" },
  mitigated_by_config: { bg: "#064e3b", color: "#a7f3d0", label: "Mitigated by Config" },
  not_applicable: { bg: "#374151", color: "#d1d5db", label: "Not Applicable" },
  unknown: { bg: "#78350f", color: "#fde68a", label: "Unknown" },
};

const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

export default function App() {
  const [tab, setTab] = useState<Tab>("verdicts");
  const [assets, setAssets] = useState<Asset[]>([]);
  const [verdicts, setVerdicts] = useState<Verdict[]>([]);
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [chain, setChain] = useState<ChainStatus | null>(null);
  const [records, setRecords] = useState<EvidenceItem[]>([]);
  const [runbook, setRunbook] = useState<Runbook | null>(null);
  const [stateFilter, setStateFilter] = useState<string>("all");
  const [expandedVerdict, setExpandedVerdict] = useState<string | null>(null);
  const [toast, setToast] = useState<string>("");
  const [busy, setBusy] = useState(false);

  // Auto-generate rule form state
  const [genAdvId, setGenAdvId] = useState("USN-6500-1");
  const [genPkg, setGenPkg] = useState("openssl");
  const [genOs, setGenOs] = useState("ubuntu-20.04");
  const [genVer, setGenVer] = useState("1.1.1f-1ubuntu2.22");

  // AI Draft form state
  const [aiAdvId, setAiAdvId] = useState("CVE-2026-4412");
  const [aiPkg, setAiPkg] = useState("nginx");
  const [aiOs, setAiOs] = useState("debian-12");
  const [aiVer, setAiVer] = useState("1.22.1-9+deb12u3");
  const [aiText, setAiText] = useState(
    "A flaw was found in nginx when the `mp4;` config directive is enabled in a server block."
  );

  // Add Asset form state
  const [newAssetName, setNewAssetName] = useState("");
  const [newAssetType, setNewAssetType] = useState("host");
  const [newAssetOs, setNewAssetOs] = useState("ubuntu-22.04");
  const [newAssetTarget, setNewAssetTarget] = useState("");

  const approvedRule = rules.find((r) => r.approved)?.rule_id || rules[0]?.rule_id || "cve-2024-7347-nginx-mp4";

  async function refresh() {
    const [a, v, r, c, rec] = await Promise.all([
      fetch(`${API_BASE}/api/assets`).then((x) => x.json()),
      fetch(`${API_BASE}/api/verdicts?latest_only=true`).then((x) => x.json()),
      fetch(`${API_BASE}/api/rules`).then((x) => x.json()),
      fetch(`${API_BASE}/api/evidence/verify`).then((x) => x.json()),
      fetch(`${API_BASE}/api/evidence/records`).then((x) => x.json()),
    ]);
    setAssets(a);
    setVerdicts(v);
    setRules(r);
    setChain(c);
    setRecords(rec);

    const targetRule = r.find((item: RuleItem) => item.approved)?.rule_id || r[0]?.rule_id;
    if (targetRule) {
      const rb = await fetch(`${API_BASE}/api/runbooks/${targetRule}`).then((x) => x.json());
      setRunbook(rb);
    }
  }

  useEffect(() => {
    refresh().catch(() => {});
  }, []);

  function notify(msg: string) {
    setToast(msg);
    setTimeout(() => setToast(""), 4500);
  }

  async function seedDemo() {
    setBusy(true);
    try {
      await fetch(`${API_BASE}/api/demo/seed`, { method: "POST" });
      await refresh();
      notify("Seeded 5-host nginx demo scenario and signed evidence ledger.");
    } finally {
      setBusy(false);
    }
  }

  async function approveRule(ruleId: string) {
    const res = await fetch(`${API_BASE}/api/rules/${ruleId}/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approver: "sec-lead", notes: "Fixture tests verified" }),
    });
    if (res.ok) {
      notify(`Approved rule ${ruleId}`);
      await refresh();
    } else {
      const err = await res.json();
      notify(`Approval blocked: ${err.detail}`);
    }
  }

  async function handleAutoGen(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await fetch(`${API_BASE}/api/rules/auto-generate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          advisory_id: genAdvId,
          package: genPkg,
          os_id: genOs,
          fixed_version: genVer,
          asset_type: ["ubuntu-20.04", "ubuntu-22.04", "ubuntu-24.04", "debian-11", "debian-12", "alpine-3.20"].includes(genOs)
            ? "host"
            : "repo",
        }),
      }).then((x) => x.json());
      notify(`Generated ${res.rule_id} (fixture tests: ${res.fixture_passed ? "PASS" : "FAIL"})`);
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  async function handleAiDraft(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await fetch(`${API_BASE}/api/rules/ai-draft`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          advisory_id: aiAdvId,
          advisory_text: aiText,
          package: aiPkg,
          os_id: aiOs,
          fixed_version: aiVer,
        }),
      }).then((x) => x.json());
      notify(`AI drafted ${res.rule_id} with ${res.citations?.length || 0} citation(s) — awaiting approval.`);
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  async function handleAddAsset(e: React.FormEvent) {
    e.preventDefault();
    if (!newAssetName.trim()) return;
    await fetch(`${API_BASE}/api/assets`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: newAssetName.trim(),
        asset_type: newAssetType,
        os_id: newAssetOs,
        host: newAssetType === "host" ? newAssetTarget : null,
        repo_path: newAssetType === "repo" ? newAssetTarget : null,
        ssh_user: newAssetType === "host" ? "attesta" : null,
      }),
    });
    setNewAssetName("");
    setNewAssetTarget("");
    notify("Added asset to inventory.");
    await refresh();
  }

  async function applyRemediation() {
    if (!runbook) return;
    if (runbook.highest_downtime_risk !== "none") {
      const ok = window.confirm(
        `Downtime Warning (${runbook.highest_downtime_risk}): Applying this fix may cause brief downtime. Proceed canary-first?`
      );
      if (!ok) return;
    }
    const res = await fetch(`${API_BASE}/api/remediate/${runbook.rule_id}/apply`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ confirm_downtime: true, dry_run: true }),
    }).then((x) => x.json());
    notify(`Canary-first dry-run complete for ${res.execution_log?.length || 0} exposed host(s).`);
    await refresh();
  }

  const assetMap = Object.fromEntries(assets.map((a) => [a.id, a]));
  const exposedCount = verdicts.filter((v) => v.state === "exposed").length;
  const closedCount = verdicts.filter((v) =>
    ["patched", "backport_patched", "mitigated_by_config"].includes(v.state)
  ).length;
  const unknownCount = verdicts.filter((v) => v.state === "unknown").length;

  const filteredVerdicts = verdicts.filter((v) => {
    if (stateFilter === "all") return true;
    if (stateFilter === "closed") {
      return ["patched", "backport_patched", "mitigated_by_config"].includes(v.state);
    }
    return v.state === stateFilter;
  });

  return (
    <div style={{ maxWidth: 1160, margin: "0 auto", padding: "28px 20px" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 20, flexWrap: "wrap", gap: 12 }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <h1 style={{ margin: 0, fontSize: 28, letterSpacing: "-0.5px" }}>Attesta</h1>
            <span style={{ fontSize: 12, background: "#1e293b", color: "#93c5fd", padding: "3px 10px", borderRadius: 999, border: "1px solid #334155" }}>
              Advisory → Verified Proof
            </span>
          </div>
          <p style={{ margin: "4px 0 0", color: "#9ca3af", fontSize: 14 }}>
            Deterministic exposure verdicts, canary-first remediation, and Ed25519-signed evidence.
          </p>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button onClick={seedDemo} disabled={busy} style={btnStyle("#2563eb")}>
            {busy ? "Working..." : "Seed 5-Host Demo"}
          </button>
          <a href={`${API_BASE}/api/evidence/report/${approvedRule}`} target="_blank" rel="noreferrer" style={linkBtnStyle}>
            Client One-Pager
          </a>
          <a href={`${API_BASE}/api/evidence/openvex/${approvedRule}`} target="_blank" rel="noreferrer" style={linkBtnStyle}>
            OpenVEX JSON
          </a>
        </div>
      </header>

      {toast && (
        <div style={{ background: "#065f46", color: "#d1fae5", padding: "10px 14px", borderRadius: 8, marginBottom: 16, fontSize: 13, border: "1px solid #047857" }}>
          {toast}
        </div>
      )}

      {/* KPI Strip */}
      <section style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 14, marginBottom: 20 }}>
        <KpiCard label="Exposed Hosts" value={String(exposedCount)} accent={exposedCount > 0 ? "#f87171" : "#4ade80"} />
        <KpiCard label="Verified Closed" value={String(closedCount)} accent="#4ade80" />
        <KpiCard label="Unknown (Never Safe)" value={String(unknownCount)} accent={unknownCount > 0 ? "#fbbf24" : "#9ca3af"} />
        <KpiCard
          label="Evidence Ledger"
          value={chain ? (chain.valid ? `VERIFIED (${chain.total_records})` : "TAMPERED") : "—"}
          accent={chain?.valid ? "#4ade80" : "#f87171"}
        />
      </section>

      {/* Tabs */}
      <nav style={{ display: "flex", gap: 8, borderBottom: "1px solid #1f2937", paddingBottom: 12, marginBottom: 20, flexWrap: "wrap" }}>
        {(
          [
            ["verdicts", `Verdicts (${verdicts.length})`],
            ["rules", `Rules & Auto-Gen (${rules.length})`],
            ["remediate", `Remediation (${runbook?.targets.length || 0})`],
            ["assets", `Inventory (${assets.length})`],
            ["evidence", `Evidence Ledger (${records.length})`],
          ] as [Tab, string][]
        ).map(([key, label]) => (
          <button
            key={key}
            onClick={() => setTab(key)}
            style={{
              background: tab === key ? "#1d4ed8" : "#111827",
              color: tab === key ? "#fff" : "#9ca3af",
              border: "1px solid #1f2937",
              padding: "8px 14px",
              borderRadius: 8,
              cursor: "pointer",
              fontWeight: 600,
              fontSize: 13,
            }}
          >
            {label}
          </button>
        ))}
      </nav>

      {/* Tab 1: Verdicts */}
      {tab === "verdicts" && (
        <section style={cardStyle}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
            <h2 style={{ margin: 0, fontSize: 18 }}>Latest Host & Repo Verdicts</h2>
            <div style={{ display: "flex", gap: 6 }}>
              {["all", "exposed", "closed", "unknown"].map((f) => (
                <button
                  key={f}
                  onClick={() => setStateFilter(f)}
                  style={{
                    background: stateFilter === f ? "#334155" : "transparent",
                    color: stateFilter === f ? "#fff" : "#9ca3af",
                    border: "1px solid #334155",
                    borderRadius: 6,
                    padding: "4px 10px",
                    fontSize: 12,
                    cursor: "pointer",
                    textTransform: "capitalize",
                  }}
                >
                  {f}
                </button>
              ))}
            </div>
          </div>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
            <thead>
              <tr style={{ borderBottom: "1px solid #1f2937", textAlign: "left", color: "#9ca3af" }}>
                <th style={{ padding: "10px 8px" }}>Asset</th>
                <th style={{ padding: "10px 8px" }}>Rule</th>
                <th style={{ padding: "10px 8px" }}>Verdict</th>
                <th style={{ padding: "10px 8px" }}>Proof / Reasons</th>
                <th style={{ padding: "10px 8px" }}>Facts</th>
              </tr>
            </thead>
            <tbody>
              {filteredVerdicts.map((v) => {
                const asset = assetMap[v.asset_id];
                const style = STATE_STYLES[v.state] || STATE_STYLES.unknown;
                const isOpen = expandedVerdict === v.id;
                return (
                  <>
                    <tr key={v.id} style={{ borderBottom: "1px solid #1f2937" }}>
                      <td style={{ padding: "10px 8px", fontWeight: 600 }}>
                        {asset ? asset.name : v.asset_id}
                        {asset?.is_canary ? <span style={{ color: "#60a5fa", fontSize: 12 }}> (Canary)</span> : ""}
                      </td>
                      <td style={{ padding: "10px 8px", color: "#9ca3af", fontSize: 13 }}>{v.rule_id}</td>
                      <td style={{ padding: "10px 8px" }}>
                        <span style={{ background: style.bg, color: style.color, padding: "3px 10px", borderRadius: 999, fontSize: 12, fontWeight: 600 }}>
                          {style.label}
                        </span>
                      </td>
                      <td style={{ padding: "10px 8px", color: "#d1d5db", fontSize: 13 }}>{v.reasons.join("; ")}</td>
                      <td style={{ padding: "10px 8px" }}>
                        <button
                          onClick={() => setExpandedVerdict(isOpen ? null : v.id)}
                          style={{ background: "#1f2937", color: "#cbd5e1", border: "1px solid #374151", borderRadius: 6, padding: "4px 8px", fontSize: 12, cursor: "pointer" }}
                        >
                          {isOpen ? "Hide" : "Inspect"}
                        </button>
                      </td>
                    </tr>
                    {isOpen && (
                      <tr key={`${v.id}-facts`} style={{ background: "#090d16", borderBottom: "1px solid #1f2937" }}>
                        <td colSpan={5} style={{ padding: 12 }}>
                          <pre style={{ margin: 0, fontSize: 12, color: "#93c5fd", overflowX: "auto" }}>
                            {JSON.stringify(v.raw_facts, null, 2)}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </>
                );
              })}
              {filteredVerdicts.length === 0 && (
                <tr>
                  <td colSpan={5} style={{ padding: 24, textAlign: "center", color: "#6b7280" }}>
                    No verdicts matching this filter. Click "Seed 5-Host Demo" to run the nginx scenario.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </section>
      )}

      {/* Tab 2: Rules & Auto-Gen */}
      {tab === "rules" && (
        <div style={{ display: "grid", gap: 16 }}>
          <section style={cardStyle}>
            <h2 style={{ marginTop: 0, fontSize: 18 }}>Loaded Rules & Approval Gate</h2>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
              <thead>
                <tr style={{ borderBottom: "1px solid #1f2937", textAlign: "left", color: "#9ca3af" }}>
                  <th style={{ padding: "8px" }}>Rule ID</th>
                  <th style={{ padding: "8px" }}>Source</th>
                  <th style={{ padding: "8px" }}>Fixture Tests</th>
                  <th style={{ padding: "8px" }}>Status</th>
                  <th style={{ padding: "8px" }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.id} style={{ borderBottom: "1px solid #1f2937" }}>
                    <td style={{ padding: "8px", fontWeight: 600 }}>{r.rule_id}</td>
                    <td style={{ padding: "8px", color: "#9ca3af" }}>{r.drafted_by_ai ? "AI Drafted" : "YAML / Auto-Gen"}</td>
                    <td style={{ padding: "8px", color: r.fixture_passed ? "#4ade80" : "#f87171" }}>
                      {r.fixture_passed ? "PASSED" : "FAILED"}
                    </td>
                    <td style={{ padding: "8px" }}>{r.approved ? "Approved" : "Pending Approval"}</td>
                    <td style={{ padding: "8px" }}>
                      {!r.approved && (
                        <button onClick={() => approveRule(r.rule_id)} style={btnStyle("#059669")}>
                          Approve
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
            <form onSubmit={handleAutoGen} style={cardStyle}>
              <h3 style={{ marginTop: 0, fontSize: 16 }}>Auto-Generate Rule (All OSes & Ecosystems)</h3>
              <div style={{ display: "grid", gap: 8 }}>
                <input value={genAdvId} onChange={(e) => setGenAdvId(e.target.value)} placeholder="Advisory ID (e.g. USN-6500-1)" style={inputStyle} />
                <input value={genPkg} onChange={(e) => setGenPkg(e.target.value)} placeholder="Package (e.g. openssl)" style={inputStyle} />
                <select value={genOs} onChange={(e) => setGenOs(e.target.value)} style={inputStyle}>
                  <option value="ubuntu-20.04">ubuntu-20.04</option>
                  <option value="ubuntu-22.04">ubuntu-22.04</option>
                  <option value="ubuntu-24.04">ubuntu-24.04</option>
                  <option value="debian-11">debian-11</option>
                  <option value="debian-12">debian-12</option>
                  <option value="alpine-3.20">alpine-3.20</option>
                  <option value="default">Repo (Packagist / npm / PyPI)</option>
                </select>
                <input value={genVer} onChange={(e) => setGenVer(e.target.value)} placeholder="Fixed version" style={inputStyle} />
                <button type="submit" disabled={busy} style={btnStyle("#0f766e")}>
                  Generate & Run Fixture Tests
                </button>
              </div>
            </form>

            <form onSubmit={handleAiDraft} style={cardStyle}>
              <h3 style={{ marginTop: 0, fontSize: 16 }}>AI Rule Drafter (With Citations)</h3>
              <div style={{ display: "grid", gap: 8 }}>
                <input value={aiAdvId} onChange={(e) => setAiAdvId(e.target.value)} placeholder="Advisory ID" style={inputStyle} />
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                  <input value={aiPkg} onChange={(e) => setAiPkg(e.target.value)} placeholder="Package" style={inputStyle} />
                  <input value={aiOs} onChange={(e) => setAiOs(e.target.value)} placeholder="OS" style={inputStyle} />
                </div>
                <input value={aiVer} onChange={(e) => setAiVer(e.target.value)} placeholder="Fixed version" style={inputStyle} />
                <textarea value={aiText} onChange={(e) => setAiText(e.target.value)} rows={2} style={inputStyle} />
                <button type="submit" disabled={busy} style={btnStyle("#7c3aed")}>
                  Draft Rule From Advisory Text
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Tab 3: Remediation */}
      {tab === "remediate" && (
        <section style={cardStyle}>
          {runbook && runbook.targets.length > 0 ? (
            <>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
                <div>
                  <h2 style={{ margin: 0, fontSize: 18 }}>Canary-First Remediation Plan ({runbook.rule_id})</h2>
                  <div style={{ fontSize: 13, color: "#9ca3af", marginTop: 4 }}>
                    Highest Downtime Risk:{" "}
                    <strong style={{ color: runbook.highest_downtime_risk === "none" ? "#4ade80" : "#fbbf24" }}>
                      {runbook.highest_downtime_risk}
                    </strong>
                  </div>
                </div>
                <button onClick={applyRemediation} style={btnStyle("#059669")}>
                  One-Click Apply (Canary-First Dry-Run)
                </button>
              </div>
              {runbook.targets.map((t) => (
                <div key={t.asset_name} style={{ borderTop: "1px solid #1f2937", paddingTop: 12, marginTop: 12, fontSize: 13 }}>
                  <div style={{ display: "flex", justifyContent: "space-between" }}>
                    <strong>
                      {t.asset_name} {t.is_canary ? "(Canary First)" : ""} — {t.os_id}
                    </strong>
                    <span style={{ color: t.downtime_risk === "none" ? "#4ade80" : "#fbbf24" }}>
                      Downtime: {t.downtime_risk}
                    </span>
                  </div>
                  <div style={{ marginTop: 6 }}>
                    <code>{t.steps.join(" && ")}</code>
                  </div>
                  <div style={{ color: "#9ca3af", marginTop: 4 }}>{t.downtime_warning}</div>
                  {t.zero_downtime_alternative && (
                    <div style={{ color: "#93c5fd", marginTop: 4 }}>
                      Zero-downtime alternative: {t.zero_downtime_alternative}
                    </div>
                  )}
                </div>
              ))}
            </>
          ) : (
            <p style={{ color: "#9ca3af", margin: 0 }}>No exposed hosts requiring remediation right now.</p>
          )}
        </section>
      )}

      {/* Tab 4: Assets */}
      {tab === "assets" && (
        <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 16 }}>
          <section style={cardStyle}>
            <h2 style={{ marginTop: 0, fontSize: 18 }}>Tracked Inventory</h2>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
              <thead>
                <tr style={{ borderBottom: "1px solid #1f2937", textAlign: "left", color: "#9ca3af" }}>
                  <th style={{ padding: "8px" }}>Name</th>
                  <th style={{ padding: "8px" }}>Type</th>
                  <th style={{ padding: "8px" }}>OS</th>
                  <th style={{ padding: "8px" }}>Role</th>
                </tr>
              </thead>
              <tbody>
                {assets.map((a) => (
                  <tr key={a.id} style={{ borderBottom: "1px solid #1f2937" }}>
                    <td style={{ padding: "8px", fontWeight: 600 }}>{a.name}</td>
                    <td style={{ padding: "8px", color: "#9ca3af" }}>{a.asset_type}</td>
                    <td style={{ padding: "8px" }}>{a.os_id || "—"}</td>
                    <td style={{ padding: "8px" }}>{a.is_canary ? "Canary" : "Standard"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
          <form onSubmit={handleAddAsset} style={cardStyle}>
            <h3 style={{ marginTop: 0, fontSize: 16 }}>Add Host or Repo</h3>
            <div style={{ display: "grid", gap: 8 }}>
              <input value={newAssetName} onChange={(e) => setNewAssetName(e.target.value)} placeholder="Name (e.g. web-06)" style={inputStyle} />
              <select value={newAssetType} onChange={(e) => setNewAssetType(e.target.value)} style={inputStyle}>
                <option value="host">SSH Host</option>
                <option value="repo">Git / App Repo</option>
              </select>
              <input value={newAssetOs} onChange={(e) => setNewAssetOs(e.target.value)} placeholder="OS (e.g. ubuntu-20.04)" style={inputStyle} />
              <input
                value={newAssetTarget}
                onChange={(e) => setNewAssetTarget(e.target.value)}
                placeholder={newAssetType === "host" ? "Hostname / IP" : "Local repo path"}
                style={inputStyle}
              />
              <button type="submit" style={btnStyle("#2563eb")}>
                Add Asset
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Tab 5: Evidence Ledger */}
      {tab === "evidence" && (
        <section style={cardStyle}>
          <h2 style={{ marginTop: 0, fontSize: 18 }}>Tamper-Evident Hash-Chained Ledger</h2>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
            <thead>
              <tr style={{ borderBottom: "1px solid #1f2937", textAlign: "left", color: "#9ca3af" }}>
                <th style={{ padding: "8px" }}>#</th>
                <th style={{ padding: "8px" }}>Event</th>
                <th style={{ padding: "8px" }}>Subject</th>
                <th style={{ padding: "8px" }}>Record Hash (SHA-256)</th>
                <th style={{ padding: "8px" }}>Prev Hash</th>
              </tr>
            </thead>
            <tbody>
              {records.map((r) => (
                <tr key={r.sequence} style={{ borderBottom: "1px solid #1f2937" }}>
                  <td style={{ padding: "8px" }}>{r.sequence}</td>
                  <td style={{ padding: "8px", fontWeight: 600 }}>{r.event_type}</td>
                  <td style={{ padding: "8px" }}>{r.subject_id}</td>
                  <td style={{ padding: "8px", fontFamily: "monospace", color: "#93c5fd" }}>{r.record_hash.slice(0, 16)}…</td>
                  <td style={{ padding: "8px", fontFamily: "monospace", color: "#6b7280" }}>{r.prev_hash.slice(0, 16)}…</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}

function KpiCard({ label, value, accent }: { label: string; value: string; accent: string }) {
  return (
    <div style={{ background: "#111827", border: "1px solid #1f2937", borderRadius: 10, padding: 16 }}>
      <div style={{ color: "#9ca3af", fontSize: 13 }}>{label}</div>
      <div style={{ fontSize: 22, fontWeight: 700, marginTop: 4, color: accent }}>{value}</div>
    </div>
  );
}

const cardStyle: React.CSSProperties = {
  background: "#111827",
  border: "1px solid #1f2937",
  borderRadius: 10,
  padding: 18,
};

const inputStyle: React.CSSProperties = {
  background: "#0b1020",
  color: "#e5e7eb",
  border: "1px solid #334155",
  borderRadius: 6,
  padding: "8px 10px",
  fontSize: 13,
};

const linkBtnStyle: React.CSSProperties = {
  background: "#1f2937",
  color: "#e5e7eb",
  padding: "9px 14px",
  borderRadius: 8,
  textDecoration: "none",
  fontWeight: 600,
  fontSize: 13,
  border: "1px solid #374151",
};

function btnStyle(bg: string): React.CSSProperties {
  return {
    background: bg,
    color: "#fff",
    border: "none",
    padding: "9px 14px",
    borderRadius: 8,
    cursor: "pointer",
    fontWeight: 600,
    fontSize: 13,
  };
}
