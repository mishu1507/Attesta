import { Fragment, useEffect, useState } from "react";

interface Asset {
  id: string;
  name: string;
  asset_type: string;
  host: string | null;
  ssh_port: number;
  ssh_user: string | null;
  repo_path: string | null;
  os_id: string | null;
  client_tag: string;
  is_canary: boolean;
}

interface Verdict {
  id: string;
  asset_id: string;
  rule_id: string;
  state: string;
  lifecycle_state?: string;
  compensating_control_owner?: string | null;
  compensating_control_expires_at?: string | null;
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
  mitigate_steps?: string[];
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

interface SweepItem {
  id: string;
  asset_name: string;
  rule_id: string;
  window_start: string | null;
  window_end: string;
  status: string;
  findings: { category: string; detail: string }[];
}

interface ChainStatus {
  valid: boolean;
  total_records: number;
  reason?: string;
}

interface DiscoveredVuln {
  cve_id: string;
  package: string;
  installed_version: string;
  fixed_version: string;
  severity: string;
  kev_listed?: boolean;
  epss_score?: number | null;
  title: string;
  status: string;
  mitigate_cmd: string;
  patch_cmd: string;
  rule_id: string | null;
}

interface FeedStatusItem {
  source: string;
  last_synced_at: string | null;
  records_synced: number;
  status: string;
  error: string | null;
}

interface DiscoveryProfile {
  source: string;
  os_id: string;
  packages: Record<string, string>;
  active_services: string[];
  containers?: { name: string; image: string }[];
}

interface RuleDetail {
  rule_id: string;
  version: number;
  status: string;
  fixture_passed: boolean;
  approved: boolean;
  citations: { sentence?: string; condition?: string }[];
  confidence: number | null;
  yaml_content: string;
}

type Section = "fleet" | "reports" | "overview" | "history" | "servers" | "discover" | "verdicts" | "fix" | "evidence";

const STATE_STYLES: Record<string, { bg: string; color: string; label: string }> = {
  exposed: { bg: "rgba(220, 38, 38, 0.14)", color: "var(--danger)", label: "Exposed" },
  patched: { bg: "rgba(16, 185, 129, 0.14)", color: "var(--ok)", label: "Patched" },
  backport_patched: { bg: "rgba(16, 185, 129, 0.14)", color: "var(--ok)", label: "Backport Patched" },
  mitigated_by_config: { bg: "rgba(16, 185, 129, 0.14)", color: "var(--ok)", label: "Mitigated by Config" },
  not_applicable: { bg: "var(--raised)", color: "var(--muted)", label: "Not Applicable" },
  unknown: { bg: "rgba(245, 158, 11, 0.16)", color: "var(--warn)", label: "Unknown" },
  check_needed: { bg: "rgba(245, 158, 11, 0.16)", color: "var(--warn)", label: "Check Needed" },
  potentially_affected: { bg: "rgba(245, 158, 11, 0.16)", color: "var(--warn)", label: "Potentially Affected" },
};

const STACK_PACKAGES = ["nginx", "openssh-server", "openssl", "curl", "livewire/livewire", "apache2", "postgresql", "redis-server"];
const API_BASE = import.meta.env.VITE_API_URL || "";

import Reports from "./Reports";
import Overview from "./Overview";
import Fleet from "./Fleet";
import History from "./History";

export default function App() {
  const [role, setRole] = useState("");
  useEffect(() => {
    fetch(API_BASE + "/api/session").then(async response => {
      if (!response.ok) throw new Error();
      setRole((await response.json()).role);
    }).catch(() => setRole("error"));
  }, []);
  if (!role) return <p>Connecting to Attesta…</p>;
  if (role === "error") return <p>Sign-in unavailable. Check your local API and credentials. <button onClick={() => location.reload()}>Retry</button></p>;
  if (role !== "admin") return <main style={{padding: 24}}><h1>Attesta · {role}</h1>
    <Overview base={API_BASE} />
    <Fleet base={API_BASE} />
    <Reports base={API_BASE} />
    <History base={API_BASE} canQueue={role === "operator"} /></main>;
  return <AdminDashboard />;
}

function AdminDashboard() {
  const [theme, setTheme] = useState<"dark" | "light">(
    () => (localStorage.getItem("attesta_theme") as "dark" | "light") || "light"
  );
  const [section, setSection] = useState<Section>("overview");
  const [demoRevision, setDemoRevision] = useState(0);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [verdicts, setVerdicts] = useState<Verdict[]>([]);
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [chain, setChain] = useState<ChainStatus | null>(null);
  const [records, setRecords] = useState<EvidenceItem[]>([]);
  const [sweeps, setSweeps] = useState<SweepItem[]>([]);
  const [driftAlerts, setDriftAlerts] = useState<Verdict[]>([]);
  const [runbook, setRunbook] = useState<Runbook | null>(null);
  const [stateFilter, setStateFilter] = useState<string>("all");
  const [groupByServer, setGroupByServer] = useState(false);
  const [expandedServer, setExpandedServer] = useState<string | null>(null);
  const [expandedVerdict, setExpandedVerdict] = useState<string | null>(null);
  const [cveSearch, setCveSearch] = useState("");
  const [hidePatched, setHidePatched] = useState(false);
  const [criticalOnly, setCriticalOnly] = useState(false);
  const [showSettingsModal, setShowSettingsModal] = useState(false);
  const [feedStatuses, setFeedStatuses] = useState<FeedStatusItem[]>([]);
  const [settingsStatus, setSettingsStatus] = useState<Record<string, unknown> | null>(null);
  const [slackUrl, setSlackUrl] = useState("");
  const [riskVerdict, setRiskVerdict] = useState<Verdict | null>(null);
  const [riskOwner, setRiskOwner] = useState("sec-lead");
  const [riskReason, setRiskReason] = useState("WAF mitigation active until next maintenance window");
  const [riskDays, setRiskDays] = useState(30);
  const [auditorMode, setAuditorMode] = useState(false);
  const [nlQuestion, setNlQuestion] = useState("");
  const [nlResults, setNlResults] = useState<{ count: number; matches: Record<string, unknown>[] } | null>(null);
  const [ticketPreview, setTicketPreview] = useState<string>("");
  const [remediateMode, setRemediateMode] = useState<"mitigate" | "patch">("mitigate");
  const [shellInput, setShellInput] = useState("");
  const [shellLog, setShellLog] = useState<string[]>([
    "attesta> Remediation console ready. Type 'help' to see commands.",
  ]);
  const [selectedRule, setSelectedRule] = useState<string>("");
  const [checkedRules, setCheckedRules] = useState<string[]>([]);
  const [toast, setToast] = useState<string>("");
  const [busy, setBusy] = useState(false);
  const [discoverBusy, setDiscoverBusy] = useState<"a" | "b" | null>(null);

  // Server Discovery & Latest Vulnerability Matcher state
  const [discAsset, setDiscAsset] = useState<string>("");
  const [discOs, setDiscOs] = useState<string>("ubuntu-24.04");
  const [discPackages, setDiscPackages] = useState<string[]>(["nginx", "openssh-server", "openssl", "curl"]);
  const [discPkgVersions, setDiscPkgVersions] = useState<Record<string, string>>({});
  const [discProfile, setDiscProfile] = useState<DiscoveryProfile | null>(null);
  const [discSources, setDiscSources] = useState<{ source: string; status: string }[]>([]);
  const [discVulns, setDiscVulns] = useState<DiscoveredVuln[]>([]);
  const [showQuickAdd, setShowQuickAdd] = useState(false);
  const [showVersionModal, setShowVersionModal] = useState(false);
  const [showDowntimeModal, setShowDowntimeModal] = useState(false);
  const [drawerRule, setDrawerRule] = useState<RuleDetail | null>(null);
  const [drawerYaml, setDrawerYaml] = useState("");
  const [drawerTestMsg, setDrawerTestMsg] = useState("");
  const [connTestMsg, setConnTestMsg] = useState<string>("");

  // Rule Gen / AI Draft state
  const [genAdvId, setGenAdvId] = useState("USN-6500-1");
  const [genPkg, setGenPkg] = useState("openssl");
  const [genOs, setGenOs] = useState("ubuntu-20.04");
  const [genVer, setGenVer] = useState("1.1.1f-1ubuntu2.22");
  const [aiAdvId, setAiAdvId] = useState("CVE-2026-4412");
  const [aiPkg, setAiPkg] = useState("nginx");
  const [aiOs, setAiOs] = useState("debian-12");
  const [aiVer, setAiVer] = useState("1.22.1-9+deb12u3");
  const [aiText, setAiText] = useState(
    "A flaw was found in nginx when the `mp4;` config directive is enabled in a server block."
  );

  // Add Asset state
  const [newAssetName, setNewAssetName] = useState("");
  const [newAssetType, setNewAssetType] = useState("host");
  const [newAssetOs, setNewAssetOs] = useState("ubuntu-24.04");
  const [newAssetTarget, setNewAssetTarget] = useState("");
  const [newAssetSshUser, setNewAssetSshUser] = useState("root");
  const [newAssetSshPort, setNewAssetSshPort] = useState(22);
  const [newAssetKeyPath, setNewAssetKeyPath] = useState("");
  const [editingAsset, setEditingAsset] = useState<Asset | null>(null);
  const [deletingAsset, setDeletingAsset] = useState<Asset | null>(null);

  const ruleWithVerdicts = verdicts[0]?.rule_id;
  const approvedRule =
    selectedRule ||
    (ruleWithVerdicts && rules.find((r) => r.rule_id === ruleWithVerdicts)?.rule_id) ||
    rules.find((r) => r.approved)?.rule_id ||
    rules[0]?.rule_id ||
    "cve-2024-7347-nginx-mp4";

  async function refresh() {
    const [a, v, r, c, rec, sw, da] = await Promise.all([
      fetch(`${API_BASE}/api/assets`).then((x) => x.json()),
      fetch(`${API_BASE}/api/verdicts?latest_only=true`).then((x) => x.json()),
      fetch(`${API_BASE}/api/rules`).then((x) => x.json()),
      fetch(`${API_BASE}/api/evidence/verify`).then((x) => x.json()),
      fetch(`${API_BASE}/api/evidence/records`).then((x) => x.json()),
      fetch(`${API_BASE}/api/sweeps`).then((x) => x.json()),
      fetch(`${API_BASE}/api/drift/alerts`).then((x) => x.json()),
    ]);
    setAssets(a);
    if (!discAsset) {
      const firstHost = a.find((item: Asset) => item.host);
      if (firstHost) setDiscAsset(firstHost.name);
    }
    setVerdicts(v);
    setRules(r);
    setChain(c);
    setRecords(rec);
    setSweeps(sw);
    setDriftAlerts(da);

    const targetRule =
      selectedRule ||
      (v[0]?.rule_id && r.find((item: RuleItem) => item.rule_id === v[0].rule_id)?.rule_id) ||
      r.find((item: RuleItem) => item.approved)?.rule_id ||
      r[0]?.rule_id;
    if (targetRule) {
      const rb = await fetch(`${API_BASE}/api/runbooks/${targetRule}`).then((x) => x.json());
      setRunbook(rb);
    }
  }

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("attesta_theme", theme);
  }, [theme]);

  useEffect(() => {
    refresh().catch(() => {});
  }, []);

  function notify(msg: string) {
    setToast(msg);
    setTimeout(() => setToast(""), 4500);
  }

  async function runDiscovery(useServer: boolean, overrideAsset?: string, useCached = false) {
    const targetAsset = overrideAsset ?? discAsset;
    setDiscoverBusy(useServer ? "a" : "b");
    try {
      const res = await fetch(`${API_BASE}/api/discover`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          asset_name: useServer && targetAsset ? targetAsset : null,
          os_id: discOs,
          packages: discPackages,
          package_versions: discPkgVersions,
          use_cached: useCached,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        notify(`Discovery failed: ${data.detail}`);
        return;
      }
      setDiscProfile(data.profile);
      setDiscSources(data.sources_checked || []);
      setDiscVulns(data.vulnerabilities || []);
      notify(`Found ${data.vulnerabilities?.length || 0} matching vulnerabilities for ${data.profile?.os_id}.`);
    } finally {
      setDiscoverBusy(null);
    }
  }

  async function testConnectionQuick() {
    if (!newAssetTarget.trim()) return;
    setConnTestMsg("Testing SSH handshake...");
    const res = await fetch(`${API_BASE}/api/assets/test-connection`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        host: newAssetTarget.trim(),
        port: Number(newAssetSshPort) || 22,
        username: newAssetSshUser.trim() || "root",
        ssh_key_path: newAssetKeyPath.trim() || null,
      }),
    }).then((x) => x.json());
    if (res.reachable) {
      setConnTestMsg(`Connected! OS: ${res.os_id} (${res.packages_found} packages detected)`);
    } else {
      setConnTestMsg(`Failed (${res.error_category}): ${res.error} — You can still save as Blind.`);
    }
  }

  async function logCopyAction(assetName: string, advisoryId: string, mode: string, ruleId?: string | null) {
    await fetch(`${API_BASE}/api/audit/copy`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ asset_name: assetName, advisory_id: advisoryId, mode, rule_id: ruleId || null }),
    }).catch(() => {});
  }

  async function openRuleDrawer(ruleId: string) {
    const res = await fetch(`${API_BASE}/api/rules/${ruleId}`);
    if (!res.ok) return;
    const data: RuleDetail = await res.json();
    setDrawerRule(data);
    setDrawerYaml(data.yaml_content);
    setDrawerTestMsg("");
  }

  async function createRuleAndScan(v: DiscoveredVuln) {
    setBusy(true);
    try {
      let ruleId = v.rule_id;
      if (!ruleId) {
        const gen = await fetch(`${API_BASE}/api/rules/auto-generate`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            advisory_id: v.cve_id,
            package: v.package,
            os_id: discProfile?.os_id || discOs,
            fixed_version: v.fixed_version === "latest" ? "9.9.9" : v.fixed_version,
            title: v.title,
            severity: v.severity,
            asset_type: v.package.includes("/") ? "repo" : "host",
          }),
        }).then((x) => x.json());
        ruleId = gen.rule_id;
      }
      if (ruleId) {
        setSelectedRule(ruleId);
        await refresh();
        await openRuleDrawer(ruleId);
        notify(`Loaded rule ${ruleId} in Rule & Verify drawer.`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function seedDemo() {
    setBusy(true);
    try {
      const response = await fetch(`${API_BASE}/api/demo/seed`, { method: "POST" });
      if (!response.ok) {
        const error = await response.json();
        notify(error.detail || "Could not seed the demo.");
        return;
      }
      await refresh();
      setDemoRevision(n => n + 1);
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
        host: newAssetType === "host" ? newAssetTarget.trim() || null : null,
        ssh_port: newAssetType === "host" ? Number(newAssetSshPort) || 22 : 22,
        ssh_user: newAssetType === "host" ? newAssetSshUser.trim() || "root" : null,
        ssh_key_path: newAssetType === "host" ? newAssetKeyPath.trim() || null : null,
        repo_path: newAssetType === "repo" ? newAssetTarget.trim() || null : null,
      }),
    });
    setNewAssetName("");
    setNewAssetTarget("");
    notify("Added asset to inventory.");
    await refresh();
  }

  async function saveEditedAsset(e: React.FormEvent) {
    e.preventDefault();
    if (!editingAsset || !editingAsset.name.trim()) return;
    const res = await fetch(`${API_BASE}/api/assets/${editingAsset.id}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: editingAsset.name.trim(),
        asset_type: editingAsset.asset_type,
        os_id: editingAsset.os_id || null,
        host: editingAsset.asset_type === "host" ? editingAsset.host?.trim() || null : null,
        ssh_port: Number(editingAsset.ssh_port) || 22,
        ssh_user: editingAsset.asset_type === "host" ? editingAsset.ssh_user?.trim() || "root" : null,
        repo_path: editingAsset.asset_type === "repo" ? editingAsset.repo_path?.trim() || null : null,
        is_canary: editingAsset.is_canary,
      }),
    });
    if (res.ok) {
      notify(`Updated ${editingAsset.name}`);
      setEditingAsset(null);
      await refresh();
    } else {
      const err = await res.json();
      notify(`Update failed: ${err.detail}`);
    }
  }

  async function confirmDeleteAsset() {
    if (!deletingAsset) return;
    const res = await fetch(`${API_BASE}/api/assets/${deletingAsset.id}`, { method: "DELETE" });
    if (res.ok) {
      notify(`Deleted ${deletingAsset.name}`);
      setDeletingAsset(null);
      await refresh();
    }
  }

  async function scanSingleAsset(assetName: string) {
    setBusy(true);
    try {
      const res = await fetch(`${API_BASE}/api/scans`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          rule_id: approvedRule,
          asset_names: [assetName],
          trigger: "manual",
          use_fixtures: false,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        notify(`Scan failed: ${data.detail}`);
        return;
      }
      const item = data.results?.[0];
      notify(`Scanned ${assetName}: ${item?.state || "done"}`);
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  async function executeApplyRemediation() {
    if (!runbook) return;
    setShowDowntimeModal(false);
    const res = await fetch(`${API_BASE}/api/remediate/${runbook.rule_id}/apply`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: remediateMode, confirm_downtime: true, dry_run: true }),
    }).then((x) => x.json());
    const logLines = (res.execution_log || []).map(
      (e: { asset_name: string; steps_planned?: string[]; status: string }) =>
        `[${e.asset_name}] (${remediateMode}) ${e.status}: ${(e.steps_planned || []).join(" && ")}`
    );
    setShellLog((prev) => [...prev, `attesta> apply --mode ${remediateMode} --dry-run`, ...logLines]);
    notify(`Canary-first ${remediateMode} dry-run complete for ${res.execution_log?.length || 0} exposed host(s).`);
    await refresh();
  }

  async function applyRemediation() {
    if (!runbook) return;
    if (remediateMode === "patch" && runbook.highest_downtime_risk !== "none") {
      setShowDowntimeModal(true);
      return;
    }
    await executeApplyRemediation();
  }

  async function runShellCommand(e: React.FormEvent) {
    e.preventDefault();
    const raw = shellInput.trim();
    if (!raw) return;
    setShellInput("");
    const cmd = raw.toLowerCase();
    const out: string[] = [`attesta> ${raw}`];

    if (cmd === "help") {
      out.push(
        "Commands:",
        "  show options        Show target hosts, active mode (mitigate/patch), and commands",
        "  set mode mitigate   Use zero-downtime config mitigation commands",
        "  set mode patch      Use full package/dependency upgrade commands",
        "  run --dry-run       Simulate canary-first execution on exposed hosts",
        "  verify              Re-scan exposed hosts to verify closure",
        "  clear               Clear console output"
      );
    } else if (cmd === "clear") {
      setShellLog([]);
      return;
    } else if (cmd === "set mode mitigate") {
      setRemediateMode("mitigate");
      out.push("[*] mode => mitigate (zero-downtime preferred)");
    } else if (cmd === "set mode patch") {
      setRemediateMode("patch");
      out.push("[*] mode => patch (full package/dependency upgrade)");
    } else if (cmd === "show options") {
      out.push(`Rule: ${runbook?.rule_id || approvedRule} | Mode: ${remediateMode}`);
      (runbook?.targets || []).forEach((t) => {
        const cmds = remediateMode === "mitigate" ? (t.mitigate_steps || t.steps) : t.steps;
        out.push(`  Target ${t.asset_name}${t.is_canary ? " (Canary)" : ""}: ${cmds.join(" && ")}`);
      });
    } else if (cmd.startsWith("run")) {
      await applyRemediation();
      return;
    } else if (cmd === "verify") {
      const targetNames = (runbook?.targets || []).map((t) => t.asset_name);
      if (targetNames.length === 0) {
        out.push("[!] No exposed targets to verify.");
      } else {
        const res = await fetch(`${API_BASE}/api/scans`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ rule_id: runbook?.rule_id || approvedRule, asset_names: targetNames, trigger: "verify", use_fixtures: false }),
        }).then((x) => x.json());
        (res.results || []).forEach((r: { asset_name: string; state: string; reasons: string[] }) => {
          out.push(`[verify] ${r.asset_name} => ${r.state} (${r.reasons.join("; ")})`);
        });
        await refresh();
      }
    } else {
      out.push(`[!] Unknown command '${raw}'. Type 'help'.`);
    }
    setShellLog((prev) => [...prev, ...out]);
  }

  async function runDriftCheck(simulateRevertAsset?: string) {
    setBusy(true);
    try {
      const res = await fetch(`${API_BASE}/api/drift/check`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          rule_id: approvedRule,
          simulate_revert_asset: simulateRevertAsset || null,
        }),
      }).then((x) => x.json());
      notify(`Drift check: ${res.checked} closed host(s) checked, ${res.drift_reopened_count} reopened.`);
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  async function runSweep(simulateIocAsset?: string) {
    setBusy(true);
    try {
      const res = await fetch(`${API_BASE}/api/sweep/${approvedRule}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ simulate_ioc_asset: simulateIocAsset || null }),
      }).then((x) => x.json());
      notify(`Compromise sweep finished across ${res.sweeps?.length || 0} host(s).`);
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  async function runNlQuery(e: React.FormEvent) {
    e.preventDefault();
    if (!nlQuestion.trim()) return;
    const res = await fetch(`${API_BASE}/api/query`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question: nlQuestion }),
    }).then((x) => x.json());
    setNlResults(res);
  }

  async function autoSyncRules() {
    setBusy(true);
    try {
      const res = await fetch(`${API_BASE}/api/rules/auto-sync`, { method: "POST" }).then((x) => x.json());
      notify(`Auto-synced ${res.generated_count} rule(s) from advisories & inventory.`);
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  async function runBatchScan() {
    const ids = checkedRules.length > 0 ? checkedRules : rules.filter((r) => r.approved).map((r) => r.rule_id);
    if (ids.length === 0) {
      notify("Select or approve at least one rule first.");
      return;
    }
    setBusy(true);
    try {
      const res = await fetch(`${API_BASE}/api/scans/batch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rule_ids: ids }),
      }).then((x) => x.json());
      notify(`Batch scan complete across ${res.rules_scanned} rule(s).`);
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  async function runBatchApprove() {
    setBusy(true);
    try {
      const res = await fetch(`${API_BASE}/api/rules/approve-bulk`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ approver: "sec-lead", rule_ids: checkedRules.length ? checkedRules : null }),
      }).then((x) => x.json());
      notify(`Bulk approved ${res.approved_count} passing rule(s).`);
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  async function runBatchApply(mode: "mitigate" | "patch") {
    const ids = checkedRules.length > 0 ? checkedRules : rules.filter((r) => r.approved).map((r) => r.rule_id);
    if (ids.length === 0) {
      notify("Select or approve at least one rule first.");
      return;
    }
    setBusy(true);
    try {
      const res = await fetch(`${API_BASE}/api/remediate/batch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rule_ids: ids, mode, confirm_downtime: true, dry_run: true }),
      }).then((x) => x.json());
      notify(`Batch ${mode} dry-run complete for ${res.count} rule(s).`);
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  async function openSettingsModal() {
    setShowSettingsModal(true);
    const [fs, st] = await Promise.all([
      fetch(`${API_BASE}/api/feeds/status`).then((x) => x.json()),
      fetch(`${API_BASE}/api/settings/status`).then((x) => x.json()),
    ]);
    setFeedStatuses(fs);
    setSettingsStatus(st);
  }

  async function syncAllFeedsNow() {
    setBusy(true);
    try {
      const res = await fetch(`${API_BASE}/api/feeds/sync/all`, { method: "POST" }).then((x) => x.json());
      notify(`Synced feeds — KEV: ${res.kev_synced}, Debian: ${res.debian_synced}, Ubuntu: ${res.ubuntu_synced}`);
      await openSettingsModal();
    } finally {
      setBusy(false);
    }
  }

  async function saveSlackConfig(e: React.FormEvent) {
    e.preventDefault();
    await fetch(`${API_BASE}/api/settings/slack`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ webhook_url: slackUrl }),
    });
    notify("Slack webhook saved.");
    await openSettingsModal();
  }

  async function submitRiskAcceptance(e: React.FormEvent) {
    e.preventDefault();
    if (!riskVerdict) return;
    const res = await fetch(`${API_BASE}/api/verdicts/${riskVerdict.id}/risk-accept`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ owner: riskOwner, reason: riskReason, expires_days: Number(riskDays) || 30 }),
    });
    if (res.ok) {
      notify(`Recorded risk acceptance for ${riskVerdict.rule_id}`);
      setRiskVerdict(null);
      await refresh();
    }
  }

  async function previewTicket(provider: "github" | "jira" | "slack") {
    const res = await fetch(`${API_BASE}/api/integrations/notify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider, rule_id: approvedRule }),
    }).then((x) => x.json());
    setTicketPreview(JSON.stringify(res.payload, null, 2));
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

  const navItems: { key: Section; title: string; subtitle: string; guide: string }[] = [
    { key: "overview", title: "Overview", subtitle: "Local assessment results", guide: "Review coverage, evidence and the latest results stored on this installation." },
    { key: "fleet", title: "Fleet", subtitle: "Enrolled servers", guide: "Review signed protection reports across groups and environments." },
    { key: "reports", title: "Reports", subtitle: "Filter and export findings", guide: "Select a scope and export all matching results as CSV, JSON or printable HTML." },
    { key: "history", title: "Scan history", subtitle: "Findings and offline rechecks",
      guide: "Review recorded results or re-evaluate saved facts with the approved rule." },
    {
      key: "servers",
      title: "1. Add Servers & Repos",
      subtitle: "Connect your servers or folders",
      guide: "Add a server (IP + SSH login) or code repo here, test the connection, and click Scan Now.",
    },
    {
      key: "discover",
      title: "2. Check for CVEs",
      subtitle: "Find bugs matching your stack",
      guide: "Pick a connected server or choose your OS & software below to list matching vulnerabilities and copy fixes.",
    },
    {
      key: "verdicts",
      title: "3. Scan Results",
      subtitle: `${verdicts.length} host status results`,
      guide: "Review which servers are Exposed, Safe, or Unknown. Click Inspect on any row to see the exact proof.",
    },
    {
      key: "fix",
      title: "4. Fix & Monitor",
      subtitle: "Apply fixes & watch for drift",
      guide: "Choose Mitigate (no downtime) or Patch (upgrade), copy or dry-run the commands, and check if old fixes broke.",
    },
    {
      key: "evidence",
      title: "5. Rules & Proof",
      subtitle: `${rules.length} rules · ${records.length} logs`,
      guide: "Select rules to approve or scan together as a group, auto-create new rules, and export client-ready proof.",
    },
  ];

  return (
    <div style={{ minHeight: "100vh" }}>
      {/* Fixed Sidebar */}
      <aside className="admin-nav"
        style={{
          position: "fixed",
          top: 0,
          left: 0,
          bottom: 0,
          width: 248,
          background: "var(--sidebar)",
          borderRight: "1px solid var(--raised)",
          padding: "24px 16px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          overflowY: "auto",
          zIndex: 20,
        }}
      >
        <div>
          <div style={{ padding: "0 8px 20px", borderBottom: "1px solid var(--raised)", marginBottom: 16 }}>
            <div style={{ fontSize: 22, fontWeight: 700, letterSpacing: "-0.4px" }}>Attesta</div>
            <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 2 }}>
              Advisory → Verified Proof
            </div>
          </div>
          <nav style={{ display: "grid", gap: 6 }}>
            {navItems.map((item) => (
              <button
                key={item.key}
                onClick={() => setSection(item.key)}
                style={{
                  textAlign: "left",
                  background: section === item.key ? "var(--surface)" : "transparent",
                  color: section === item.key ? "var(--text)" : "var(--muted)",
                  border: section === item.key ? "1px solid var(--raised)" : "1px solid transparent",
                  borderLeft: section === item.key ? "3px solid var(--accent)" : "3px solid transparent",
                  padding: "10px 12px",
                  borderRadius: 8,
                  cursor: "pointer",
                }}
              >
                <div style={{ fontWeight: section === item.key ? 700 : 600, fontSize: 13 }}>{item.title}</div>
                <div style={{ fontSize: 11, color: "var(--muted)", marginTop: 2 }}>{item.subtitle}</div>
              </button>
            ))}
          </nav>
        </div>

        <div style={{ display: "grid", gap: 8, paddingTop: 16, borderTop: "1px solid var(--raised)" }}>
          <button onClick={openSettingsModal} style={secondaryBtnStyle}>
            Settings &amp; Feeds
          </button>
          <button onClick={() => setAuditorMode(!auditorMode)} style={secondaryBtnStyle}>
            {auditorMode ? "Exit Auditor View" : "Auditor View"}
          </button>
          <button onClick={() => setTheme(theme === "dark" ? "light" : "dark")} style={secondaryBtnStyle}>
            {theme === "dark" ? "Switch to Light" : "Switch to Dark"}
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="admin-body" style={{ marginLeft: 248, minWidth: 0, padding: "28px 32px", maxWidth: "calc(100vw - 248px)" }}>
        <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 22, flexWrap: "wrap", gap: 12 }}>
          <div>
            <h1 style={{ margin: 0, fontSize: 22, fontWeight: 700 }}>
              {navItems.find((n) => n.key === section)?.title}
            </h1>
            <p style={{ margin: "4px 0 0", color: "var(--muted)", fontSize: 13 }}>
              {auditorMode
                ? "Read-only auditor mode active — viewing verified proof and exports only."
                : navItems.find((n) => n.key === section)?.guide}
            </p>
          </div>
          {section !== "fleet" && <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            {!auditorMode && (
              <button onClick={seedDemo} disabled={busy} style={primaryBtnStyle}>
                {busy ? "Working..." : "Seed Demo"}
              </button>
            )}
            <a href={`${API_BASE}/api/evidence/pdf/${approvedRule}`} target="_blank" rel="noreferrer" style={secondaryBtnStyle}>
              PDF Report
            </a>
            <a href={`${API_BASE}/api/evidence/report/${approvedRule}`} target="_blank" rel="noreferrer" style={secondaryBtnStyle}>
              One-Pager
            </a>
            <a href={`${API_BASE}/api/evidence/openvex/${approvedRule}`} target="_blank" rel="noreferrer" style={secondaryBtnStyle}>
              OpenVEX
            </a>
            <a href={`${API_BASE}/api/evidence/csaf/${approvedRule}`} target="_blank" rel="noreferrer" style={secondaryBtnStyle}>
              CSAF 2.0
            </a>
          </div>}
        </header>

        {toast && (
          <div style={{ background: "var(--surface)", color: "var(--ok)", padding: "10px 14px", borderRadius: 10, marginBottom: 16, fontSize: 13, border: "1px solid var(--raised)" }}>
            {toast}
          </div>
        )}

        {/* KPI Strip */}
        {section === "fleet" ? <Fleet base={API_BASE}/> : section === "overview" ? <Overview key={demoRevision} base={API_BASE} history={() => setSection("history")} reports={() => setSection("reports")} /> : (<section style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 14, marginBottom: 22 }}>
          <KpiCard label="Exposed verdicts" value={String(exposedCount)} accent={exposedCount > 0 ? "var(--danger)" : "var(--ok)"} />
          <KpiCard label="Verified Closed" value={String(closedCount)} accent="var(--ok)" />
          <KpiCard label="Unknown (Never Safe)" value={String(unknownCount)} accent={unknownCount > 0 ? "var(--warn)" : "var(--muted)"} />
          <KpiCard
            label="Evidence Ledger"
            value={chain ? (!chain.total_records ? "EMPTY" : chain.valid ? `VERIFIED (${chain.total_records})` : "TAMPERED") : "—"}
            accent={chain?.valid ? "var(--ok)" : "var(--danger)"}
          />
        </section>)}

        {/* SECTION 1: ADD SERVERS & REPOS */}
        {section === "servers" && (
          <div style={{ display: "grid", gridTemplateColumns: auditorMode ? "1fr" : "1.7fr 1fr", gap: 16 }}>
            <section style={cardStyle}>
              <h2 style={{ marginTop: 0, fontSize: 16 }}>Connected Servers &amp; Code Repos</h2>
              <p style={{ margin: "0 0 12px", fontSize: 13, color: "var(--muted)" }}>
                Use <strong>Discover CVEs</strong> to list all matching bugs on a server, or <strong>Scan Now</strong> to check the active rule.
              </p>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--raised)", textAlign: "left", color: "var(--muted)" }}>
                    <th style={{ padding: "8px" }}>Name</th>
                    <th style={{ padding: "8px" }}>Target</th>
                    <th style={{ padding: "8px" }}>OS</th>
                    <th style={{ padding: "8px" }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map((a) => (
                    <tr key={a.id} style={{ borderBottom: "1px solid var(--raised)" }}>
                      <td style={{ padding: "8px", fontWeight: 600 }}>
                        {a.name}
                        {a.is_canary ? <span style={{ color: "var(--accent)", fontSize: 12 }}> (Canary)</span> : ""}
                      </td>
                      <td style={{ padding: "8px", color: "var(--muted)", fontSize: 13 }}>
                        {a.asset_type === "host"
                          ? a.host
                            ? `${a.ssh_user || "root"}@${a.host}:${a.ssh_port || 22}`
                            : "demo-host"
                          : a.repo_path || "repo"}
                      </td>
                      <td style={{ padding: "8px" }}>{a.os_id || "—"}</td>
                      <td style={{ padding: "8px" }}>
                        {!auditorMode && (
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                            {a.host && (
                              <button
                                onClick={() => {
                                  setDiscAsset(a.name);
                                  setSection("discover");
                                  runDiscovery(true, a.name);
                                }}
                                disabled={busy}
                                style={secondaryBtnStyle}
                              >
                                Discover CVEs
                              </button>
                            )}
                            <button onClick={() => scanSingleAsset(a.name)} disabled={busy} style={primaryBtnStyle}>
                              Scan Now
                            </button>
                            <button onClick={() => setEditingAsset({ ...a })} style={secondaryBtnStyle}>
                              Edit
                            </button>
                            <button
                              onClick={() => setDeletingAsset(a)}
                              style={{ ...secondaryBtnStyle, color: "var(--danger)" }}
                            >
                              Delete
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
            {!auditorMode && (
              <form onSubmit={handleAddAsset} style={cardStyle}>
                <h3 style={{ marginTop: 0, fontSize: 16 }}>Add New Host or Repo</h3>
                <p style={{ margin: "0 0 12px", fontSize: 13, color: "var(--muted)" }}>
                  Add an SSH server or local/remote app folder, test the login, and save it.
                </p>
                <div style={{ display: "grid", gap: 8 }}>
                  <input value={newAssetName} onChange={(e) => setNewAssetName(e.target.value)} placeholder="Name (e.g. prod-web-01)" style={inputStyle} />
                  <select value={newAssetType} onChange={(e) => setNewAssetType(e.target.value)} style={inputStyle}>
                    <option value="host">SSH Host (Server)</option>
                    <option value="repo">Git / App Repo (Code Folder)</option>
                  </select>
                  <input value={newAssetOs} onChange={(e) => setNewAssetOs(e.target.value)} placeholder="OS (e.g. ubuntu-24.04)" style={inputStyle} />
                  <input
                    value={newAssetTarget}
                    onChange={(e) => setNewAssetTarget(e.target.value)}
                    placeholder={newAssetType === "host" ? "IP, DNS, or ~/.ssh/config alias" : "Local or remote repo path"}
                    style={inputStyle}
                  />
                  {newAssetType === "host" && (
                    <>
                      <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 8 }}>
                        <input value={newAssetSshUser} onChange={(e) => setNewAssetSshUser(e.target.value)} placeholder="SSH user" style={inputStyle} />
                        <input type="number" value={newAssetSshPort} onChange={(e) => setNewAssetSshPort(Number(e.target.value))} placeholder="Port" style={inputStyle} />
                      </div>
                      <input
                        value={newAssetKeyPath}
                        onChange={(e) => setNewAssetKeyPath(e.target.value)}
                        placeholder="PEM key path (optional)"
                        style={inputStyle}
                      />
                      {connTestMsg && <div style={{ fontSize: 12, color: "var(--muted)" }}>{connTestMsg}</div>}
                    </>
                  )}
                  <div style={{ display: "flex", gap: 8 }}>
                    {newAssetType === "host" && (
                      <button type="button" onClick={testConnectionQuick} style={secondaryBtnStyle}>
                        Test Connection
                      </button>
                    )}
                    <button type="submit" style={{ ...primaryBtnStyle, flex: 1 }}>
                      Save Host / Repo
                    </button>
                  </div>
                </div>
              </form>
            )}
          </div>
        )}

        {/* SECTION 2: CHECK FOR CVES (DISCOVERY) */}
        {section === "reports" && <Reports base={API_BASE} />}
        {section === "history" && <History base={API_BASE} canQueue />}
        {section === "discover" && (
          <div style={{ display: "grid", gap: 18 }}>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
              <section style={cardStyle}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                  <h2 style={{ margin: 0, fontSize: 16 }}>Option A: Auto-Scan a Server’s Config</h2>
                  {!auditorMode && (
                    <button onClick={() => setShowQuickAdd(!showQuickAdd)} style={secondaryBtnStyle}>
                      {showQuickAdd ? "Close" : "+ Add New Server"}
                    </button>
                  )}
                </div>
                <p style={{ color: "var(--muted)", fontSize: 13, marginTop: 6 }}>
                  Connects over read-only SSH, detects OS + installed packages + services, and lists every matching CVE.
                </p>
                <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
                  <select value={discAsset} onChange={(e) => setDiscAsset(e.target.value)} style={{ ...inputStyle, flex: 1 }}>
                    <option value="">Select an SSH host...</option>
                    {assets.filter((a) => a.host).map((a) => (
                      <option key={a.id} value={a.name}>
                        {a.name} ({a.host})
                      </option>
                    ))}
                  </select>
                  <button onClick={() => runDiscovery(true)} disabled={discoverBusy !== null || !discAsset} style={primaryBtnStyle}>
                    {discoverBusy === "a" ? "Scanning..." : "Scan Server Config"}
                  </button>
                </div>

                {showQuickAdd && !auditorMode && (
                  <form
                    onSubmit={async (e) => {
                      await handleAddAsset(e);
                      setShowQuickAdd(false);
                      if (newAssetName.trim()) setDiscAsset(newAssetName.trim());
                    }}
                    style={{ marginTop: 14, paddingTop: 14, borderTop: "1px solid var(--raised)", display: "grid", gap: 8 }}
                  >
                    <div style={{ fontSize: 13, fontWeight: 600 }}>Quick Add SSH Server or Repo</div>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                      <input value={newAssetName} onChange={(e) => setNewAssetName(e.target.value)} placeholder="Name (e.g. prod-01)" style={inputStyle} />
                      <input value={newAssetTarget} onChange={(e) => setNewAssetTarget(e.target.value)} placeholder="IP, DNS, or SSH alias" style={inputStyle} />
                    </div>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 8 }}>
                      <input value={newAssetSshUser} onChange={(e) => setNewAssetSshUser(e.target.value)} placeholder="SSH user (root)" style={inputStyle} />
                      <input type="number" value={newAssetSshPort} onChange={(e) => setNewAssetSshPort(Number(e.target.value))} placeholder="Port (22)" style={inputStyle} />
                      <input value={newAssetKeyPath} onChange={(e) => setNewAssetKeyPath(e.target.value)} placeholder="PEM path (optional)" style={inputStyle} />
                    </div>
                    {connTestMsg && <div style={{ fontSize: 12, color: "var(--muted)" }}>{connTestMsg}</div>}
                    <div style={{ display: "flex", gap: 8 }}>
                      <button type="button" onClick={testConnectionQuick} style={secondaryBtnStyle}>Test Connection</button>
                      <button type="submit" style={primaryBtnStyle}>Save Server</button>
                    </div>
                  </form>
                )}
              </section>

              <section style={cardStyle}>
                <h2 style={{ marginTop: 0, fontSize: 16 }}>Option B: Choose Your Server Stack</h2>
                <div style={{ display: "grid", gap: 10 }}>
                  <select value={discOs} onChange={(e) => setDiscOs(e.target.value)} style={inputStyle}>
                    <option value="ubuntu-24.04">Ubuntu 24.04 LTS</option>
                    <option value="ubuntu-22.04">Ubuntu 22.04 LTS</option>
                    <option value="ubuntu-20.04">Ubuntu 20.04 LTS</option>
                    <option value="debian-12">Debian 12</option>
                    <option value="alpine-3.20">Alpine 3.20</option>
                  </select>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {STACK_PACKAGES.map((pkg) => {
                      const active = discPackages.includes(pkg);
                      return (
                        <button
                          key={pkg}
                          type="button"
                          onClick={() =>
                            setDiscPackages(active ? discPackages.filter((p) => p !== pkg) : [...discPackages, pkg])
                          }
                          style={{
                            background: active ? "var(--accent)" : "var(--code-bg)",
                            color: active ? "#fff" : "var(--muted)",
                            border: "1px solid var(--raised)",
                            borderRadius: 999,
                            padding: "4px 10px",
                            fontSize: 12,
                            cursor: "pointer",
                          }}
                        >
                          {pkg}
                        </button>
                      );
                    })}
                  </div>
                    <div style={{ display: "flex", gap: 8 }}>
                      <button
                        onClick={() => setShowVersionModal(true)}
                        style={secondaryBtnStyle}
                      >
                        Set Versions
                      </button>
                      <button onClick={() => runDiscovery(false)} disabled={discoverBusy !== null} style={{ ...primaryBtnStyle, flex: 1 }}>
                        {discoverBusy === "b" ? "Searching..." : "Find Latest Vulnerabilities"}
                      </button>
                    </div>
                </div>
              </section>
            </div>

            {discProfile && (
              <section style={cardStyle}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12, flexWrap: "wrap", gap: 8 }}>
                  <div>
                    <h2 style={{ margin: 0, fontSize: 16 }}>
                      Discovered Configuration ({discProfile.source} · {discProfile.os_id})
                    </h2>
                    <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 4 }}>
                      Services: {discProfile.active_services.length ? discProfile.active_services.join(", ") : "manual stack"}
                      {discProfile.containers && discProfile.containers.length > 0 && (
                        <> · Containers: {discProfile.containers.map((c) => `${c.name} (${c.image})`).join(", ")}</>
                      )}
                      {discSources.length > 0 && (
                        <>
                          {" "}· Sources:{" "}
                          {discSources.map((s) => `${s.source} (${s.status})`).join(", ")}
                        </>
                      )}
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {Object.entries(discProfile.packages).map(([k, v]) => (
                      <span key={k} style={{ background: "var(--code-bg)", border: "1px solid var(--raised)", borderRadius: 6, padding: "4px 8px", fontSize: 12 }}>
                        <strong>{k}</strong>: {v}
                      </span>
                    ))}
                  </div>
                </div>

                <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 12, flexWrap: "wrap" }}>
                  <input
                    value={cveSearch}
                    onChange={(e) => setCveSearch(e.target.value)}
                    placeholder="Filter CVEs (e.g. CVE-2024, nginx, openssh)..."
                    style={{ ...inputStyle, flex: 1, minWidth: 200 }}
                  />
                  <button
                    onClick={() => setHidePatched(!hidePatched)}
                    style={hidePatched ? primaryBtnStyle : secondaryBtnStyle}
                  >
                    {hidePatched ? "Showing Unpatched" : "Hide Patched"}
                  </button>
                  <button
                    onClick={() => setCriticalOnly(!criticalOnly)}
                    style={criticalOnly ? primaryBtnStyle : secondaryBtnStyle}
                  >
                    {criticalOnly ? "KEV / Critical Only ✓" : "KEV / Critical Only"}
                  </button>
                </div>

                <div style={{ overflowX: "auto" }}>
                  <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
                    <thead>
                      <tr style={{ borderBottom: "1px solid var(--raised)", textAlign: "left", color: "var(--muted)" }}>
                        <th style={{ padding: "8px" }}>CVE / Advisory</th>
                        <th style={{ padding: "8px" }}>Package</th>
                        <th style={{ padding: "8px" }}>Installed → Fixed</th>
                        <th style={{ padding: "8px" }}>Status</th>
                        <th style={{ padding: "8px" }}>Choose Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {discVulns
                        .filter((v) => {
                          if (hidePatched && v.status === "patched") return false;
                          if (criticalOnly && !v.kev_listed && v.severity !== "critical") return false;
                          if (cveSearch.trim()) {
                            const q = cveSearch.toLowerCase();
                            return (
                              v.cve_id.toLowerCase().includes(q) ||
                              v.package.toLowerCase().includes(q) ||
                              v.title.toLowerCase().includes(q)
                            );
                          }
                          return true;
                        })
                        .map((v) => {
                          const st = STATE_STYLES[v.status] || STATE_STYLES.check_needed;
                          return (
                            <tr key={`${v.cve_id}-${v.package}`} style={{ borderBottom: "1px solid var(--raised)" }}>
                              <td style={{ padding: "10px 8px" }}>
                                <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                                  <strong>{v.cve_id}</strong>
                                  {v.kev_listed && (
                                    <span style={{ background: "rgba(220, 38, 38, 0.16)", color: "var(--danger)", fontSize: 10, fontWeight: 700, padding: "2px 6px", borderRadius: 4 }}>
                                      CISA KEV
                                    </span>
                                  )}
                                  {v.severity === "critical" && (
                                    <span style={{ background: "rgba(245, 158, 11, 0.16)", color: "var(--warn)", fontSize: 10, fontWeight: 700, padding: "2px 6px", borderRadius: 4 }}>
                                      CRITICAL
                                    </span>
                                  )}
                                </div>
                                <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 2 }}>{v.title}</div>
                              </td>
                            <td style={{ padding: "10px 8px" }}>{v.package}</td>
                            <td style={{ padding: "10px 8px", fontFamily: "monospace", fontSize: 12 }}>
                              {v.installed_version} → {v.fixed_version}
                            </td>
                            <td style={{ padding: "10px 8px" }}>
                              <span style={{ background: st.bg, color: st.color, padding: "3px 9px", borderRadius: 999, fontSize: 11, fontWeight: 600 }}>
                                {st.label}
                              </span>
                            </td>
                            <td style={{ padding: "10px 8px" }}>
                              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                                <button
                                  onClick={() => {
                                    navigator.clipboard?.writeText(`# Host: ${discProfile.source} | Advisory: ${v.cve_id} | Mode: mitigate\n${v.mitigate_cmd}`);
                                    logCopyAction(discProfile.source, v.cve_id, "mitigate", v.rule_id);
                                    notify(`Copied zero-downtime mitigation for ${v.cve_id}`);
                                  }}
                                  style={secondaryBtnStyle}
                                >
                                  Mitigate (Copy)
                                </button>
                                <button
                                  onClick={() => {
                                    navigator.clipboard?.writeText(`# Host: ${discProfile.source} | Advisory: ${v.cve_id} | Mode: patch\n${v.patch_cmd}`);
                                    logCopyAction(discProfile.source, v.cve_id, "patch", v.rule_id);
                                    notify(`Copied patch command for ${v.cve_id}`);
                                  }}
                                  style={secondaryBtnStyle}
                                >
                                  Patch (Copy)
                                </button>
                                {!auditorMode && (
                                  <button onClick={() => createRuleAndScan(v)} disabled={busy} style={primaryBtnStyle}>
                                    Rule & Verify
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </div>
        )}

        {/* SECTION 3: VERDICTS */}
        {section === "verdicts" && (
          <section style={cardStyle}>
            <form onSubmit={runNlQuery} style={{ display: "flex", gap: 8, marginBottom: 16 }}>
              <input
                value={nlQuestion}
                onChange={(e) => setNlQuestion(e.target.value)}
                placeholder='Ask Attesta (e.g. "which hosts still expose nginx?" or "show unknown hosts")'
                style={{ ...inputStyle, flex: 1 }}
              />
              <button type="submit" style={primaryBtnStyle}>Ask</button>
              {nlResults && (
                <button type="button" onClick={() => setNlResults(null)} style={secondaryBtnStyle}>Clear</button>
              )}
            </form>
            {nlResults && (
              <div style={{ background: "var(--code-bg)", border: "1px solid var(--raised)", borderRadius: 10, padding: 12, marginBottom: 16, fontSize: 13 }}>
                <strong>Query Results ({nlResults.count}):</strong>
                <pre style={{ margin: "6px 0 0", overflowX: "auto" }}>{JSON.stringify(nlResults.matches, null, 2)}</pre>
              </div>
            )}
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14, flexWrap: "wrap", gap: 8 }}>
              <h2 style={{ margin: 0, fontSize: 16, fontWeight: 600 }}>Latest Host & Repo Verdicts</h2>
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                <button
                  onClick={() => setGroupByServer(!groupByServer)}
                  style={groupByServer ? primaryBtnStyle : secondaryBtnStyle}
                >
                  {groupByServer ? "Grouped by Server ✓" : "Group by Server"}
                </button>
                {["all", "exposed", "closed", "unknown"].map((f) => (
                  <button
                    key={f}
                    onClick={() => setStateFilter(f)}
                    style={{
                      background: stateFilter === f ? "var(--raised)" : "transparent",
                      color: stateFilter === f ? "var(--text)" : "var(--muted)",
                      border: "1px solid var(--raised)",
                      borderRadius: 8,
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
            {groupByServer ? (
              <div style={{ display: "grid", gap: 10 }}>
                {assets.map((a) => {
                  const hostVerdicts = filteredVerdicts.filter((v) => v.asset_id === a.id);
                  if (hostVerdicts.length === 0) return null;
                  const exp = hostVerdicts.filter((v) => v.state === "exposed" && v.lifecycle_state !== "risk_accepted").length;
                  const cls = hostVerdicts.filter((v) => ["patched", "backport_patched", "mitigated_by_config"].includes(v.state)).length;
                  const unk = hostVerdicts.filter((v) => v.state === "unknown").length;
                  const isExpOpen = expandedServer === a.id;
                  return (
                    <div key={a.id} style={{ border: "1px solid var(--raised)", borderRadius: 10, padding: 14, background: "var(--code-bg)" }}>
                      <div
                        style={{ display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer", gap: 8 }}
                        onClick={() => setExpandedServer(isExpOpen ? null : a.id)}
                      >
                        <div>
                          <strong style={{ fontSize: 15 }}>{a.name}</strong>{" "}
                          <span style={{ fontSize: 12, color: "var(--muted)" }}>({a.os_id || a.asset_type})</span>
                        </div>
                        <div style={{ display: "flex", gap: 8, fontSize: 12, alignItems: "center" }}>
                          {exp > 0 && <span style={{ color: "var(--danger)", fontWeight: 700 }}>{exp} Exposed</span>}
                          {cls > 0 && <span style={{ color: "var(--ok)", fontWeight: 700 }}>{cls} Closed</span>}
                          {unk > 0 && <span style={{ color: "var(--warn)", fontWeight: 700 }}>{unk} Unknown</span>}
                          <span style={{ color: "var(--muted)" }}>{isExpOpen ? "▲" : "▼"}</span>
                        </div>
                      </div>
                      {isExpOpen && (
                        <div style={{ marginTop: 10, borderTop: "1px solid var(--raised)", paddingTop: 10, display: "grid", gap: 8 }}>
                          {hostVerdicts.map((v) => (
                            <div key={v.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 13, gap: 8 }}>
                              <div>
                                <strong>{v.rule_id}</strong> — <span style={{ color: "var(--muted)" }}>{v.reasons.join("; ")}</span>
                              </div>
                              <div style={{ display: "flex", gap: 6 }}>
                                <span style={{ background: (STATE_STYLES[v.state] || STATE_STYLES.unknown).bg, color: (STATE_STYLES[v.state] || STATE_STYLES.unknown).color, padding: "2px 8px", borderRadius: 999, fontSize: 11, fontWeight: 600 }}>
                                  {v.lifecycle_state === "risk_accepted" ? "Risk Accepted" : (STATE_STYLES[v.state] || STATE_STYLES.unknown).label}
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            ) : (
            <div style={{ overflowX: "auto", width: "100%" }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--raised)", textAlign: "left", color: "var(--muted)" }}>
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
                      <Fragment key={v.id}>
                        <tr style={{ borderBottom: "1px solid var(--raised)" }}>
                          <td style={{ padding: "10px 8px", fontWeight: 600 }}>
                            {asset ? asset.name : v.asset_id}
                            {asset?.is_canary ? <span style={{ color: "var(--accent)", fontSize: 12 }}> (Canary)</span> : ""}
                          </td>
                          <td style={{ padding: "10px 8px", color: "var(--muted)", fontSize: 13 }}>{v.rule_id}</td>
                          <td style={{ padding: "10px 8px" }}>
                            <span style={{ background: style.bg, color: style.color, padding: "3px 10px", borderRadius: 999, fontSize: 12, fontWeight: 600, whiteSpace: "nowrap" }}>
                              {v.lifecycle_state === "risk_accepted" ? "Risk Accepted" : style.label}
                            </span>
                            {v.lifecycle_state === "risk_accepted" && v.compensating_control_expires_at && (
                              <div style={{ fontSize: 11, color: "var(--muted)", marginTop: 3 }}>
                                Expires {new Date(v.compensating_control_expires_at).toLocaleDateString()}
                              </div>
                            )}
                          </td>
                          <td style={{ padding: "10px 8px", fontSize: 13 }}>
                          <div>{v.reasons.join("; ")}</div>
                          <div style={{ display: "flex", gap: 6, marginTop: 6, flexWrap: "wrap", fontSize: 11 }}>
                            <span style={{ color: v.state === "exposed" ? "var(--danger)" : "var(--ok)", fontWeight: 600 }}>
                              {v.state === "exposed" ? "● Exposed" : "✓ Verified"}
                            </span>
                            <span style={{ color: "var(--muted)" }}>→</span>
                            <span style={{ color: sweeps.some((s) => s.asset_name === (asset?.name || "")) ? "var(--ok)" : "var(--muted)" }}>
                              {sweeps.some((s) => s.asset_name === (asset?.name || "")) ? "✓ Swept" : "○ Sweep"}
                            </span>
                            <span style={{ color: "var(--muted)" }}>→</span>
                            <span style={{ color: v.drift_reopened ? "var(--danger)" : "var(--muted)" }}>
                              {v.drift_reopened ? "⚠ Drift Reopened" : "◎ Drift Watch"}
                            </span>
                          </div>
                        </td>
                          <td style={{ padding: "10px 8px" }}>
                            <div style={{ display: "flex", gap: 6 }}>
                              <button onClick={() => setExpandedVerdict(isOpen ? null : v.id)} style={secondaryBtnStyle}>
                                {isOpen ? "Hide" : "Inspect"}
                              </button>
                              {v.state === "exposed" && v.lifecycle_state !== "risk_accepted" && !auditorMode && (
                                <button onClick={() => setRiskVerdict(v)} style={secondaryBtnStyle}>
                                  Risk Accept
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                        {isOpen && (
                          <tr style={{ background: "var(--code-bg)", borderBottom: "1px solid var(--raised)" }}>
                            <td colSpan={5} style={{ padding: 14 }}>
                              <FactsView facts={v.raw_facts} />
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                  {filteredVerdicts.length === 0 && (
                    <tr>
                      <td colSpan={5} style={{ padding: 24, textAlign: "center", color: "var(--muted)" }}>
                        No verdicts yet. Use Servers & Discovery or click Seed Demo.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            )}
          </section>
        )}

        {/* SECTION 3: FIX & DRIFT */}
        {section === "fix" && (
          <div style={{ display: "grid", gap: 16 }}>
            <section style={cardStyle}>
              {runbook && runbook.targets.length > 0 ? (
                <>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14, flexWrap: "wrap", gap: 10 }}>
                    <div>
                      <h2 style={{ margin: 0, fontSize: 16 }}>Canary-First Remediation Plan ({runbook.rule_id})</h2>
                      <div style={{ fontSize: 13, color: "var(--muted)", marginTop: 4 }}>
                        Active Mode: <strong>{remediateMode === "mitigate" ? "Mitigate (Zero-Downtime)" : "Patch (Full Upgrade)"}</strong> &bull; Downtime Risk:{" "}
                        <strong style={{ color: (remediateMode === "mitigate" || runbook.highest_downtime_risk === "none") ? "var(--ok)" : "var(--warn)" }}>
                          {remediateMode === "mitigate" ? "none (config/route)" : runbook.highest_downtime_risk}
                        </strong>
                      </div>
                    </div>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      <button onClick={() => setRemediateMode("mitigate")} style={remediateMode === "mitigate" ? primaryBtnStyle : secondaryBtnStyle}>
                        Mitigate (No Downtime)
                      </button>
                      <button onClick={() => setRemediateMode("patch")} style={remediateMode === "patch" ? primaryBtnStyle : secondaryBtnStyle}>
                        Patch (Upgrade)
                      </button>
                      <button onClick={() => previewTicket("github")} style={secondaryBtnStyle}>GitHub Issue</button>
                      <button onClick={() => previewTicket("jira")} style={secondaryBtnStyle}>Jira Ticket</button>
                      <button onClick={() => previewTicket("slack")} style={secondaryBtnStyle}>Slack Alert</button>
                      {!auditorMode && (
                        <button onClick={applyRemediation} style={primaryBtnStyle}>
                          Simulate Canary-First
                        </button>
                      )}
                    </div>
                  </div>
                  {ticketPreview && (
                    <pre style={{ background: "var(--code-bg)", border: "1px solid var(--raised)", borderRadius: 10, padding: 12, fontSize: 12, overflowX: "auto" }}>
                      {ticketPreview}
                    </pre>
                  )}
                  {runbook.targets.map((t) => {
                    const activeCmds = remediateMode === "mitigate" ? (t.mitigate_steps || t.steps) : t.steps;
                    const cmdText = activeCmds.join(" && ");
                    return (
                      <div key={t.asset_name} style={{ borderTop: "1px solid var(--raised)", paddingTop: 12, marginTop: 12, fontSize: 13 }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                          <strong>
                            {t.asset_name} {t.is_canary ? "(Canary First)" : ""} — {t.os_id}
                          </strong>
                          <button
                            onClick={() => {
                              navigator.clipboard?.writeText(cmdText);
                              notify(`Copied ${remediateMode} command for ${t.asset_name}`);
                            }}
                            style={secondaryBtnStyle}
                          >
                            Copy Command
                          </button>
                        </div>
                        <pre style={{ margin: "8px 0 4px", background: "var(--code-bg)", border: "1px solid var(--raised)", borderRadius: 8, padding: "10px 12px", fontSize: 12, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                          {cmdText}
                        </pre>
                        <div style={{ color: "var(--muted)", marginTop: 4 }}>{t.downtime_warning}</div>
                        <div style={{ color: "var(--muted)", marginTop: 2, fontSize: 12 }}>
                          Rollback: <code>{t.rollback.join(" && ")}</code>
                        </div>
                      </div>
                    );
                  })}
                </>
              ) : (
                <p style={{ color: "var(--muted)", margin: 0 }}>No exposed hosts requiring remediation for {approvedRule}.</p>
              )}
            </section>

            <section style={cardStyle}>
              <h3 style={{ marginTop: 0, fontSize: 15 }}>Attesta Remediation Console</h3>
              <pre
                style={{
                  background: "var(--code-bg)",
                  border: "1px solid var(--raised)",
                  borderRadius: 8,
                  padding: 12,
                  fontSize: 12,
                  lineHeight: 1.5,
                  minHeight: 130,
                  maxHeight: 240,
                  overflowY: "auto",
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word",
                  margin: "0 0 10px",
                }}
              >
                {shellLog.join("\n")}
              </pre>
              <form onSubmit={runShellCommand} style={{ display: "flex", gap: 8 }}>
                <input
                  value={shellInput}
                  onChange={(e) => setShellInput(e.target.value)}
                  placeholder="attesta> type 'help', 'show options', 'set mode mitigate', 'run --dry-run', or 'verify'"
                  style={{ ...inputStyle, flex: 1, fontFamily: "monospace" }}
                />
                <button type="submit" style={primaryBtnStyle}>Execute</button>
              </form>
            </section>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
              <section style={cardStyle}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12, flexWrap: "wrap", gap: 8 }}>
                  <h3 style={{ margin: 0, fontSize: 15 }}>Drift Re-Verification</h3>
                  {!auditorMode && (
                    <div style={{ display: "flex", gap: 6 }}>
                      <button onClick={() => runDriftCheck()} disabled={busy} style={primaryBtnStyle}>Check</button>
                      <button onClick={() => runDriftCheck("web-prod-04")} disabled={busy} style={secondaryBtnStyle}>Simulate Revert</button>
                    </div>
                  )}
                </div>
                {driftAlerts.length === 0 ? (
                  <p style={{ color: "var(--muted)", margin: 0, fontSize: 13 }}>No drift regressions detected.</p>
                ) : (
                  driftAlerts.map((d) => (
                    <div key={d.id} style={{ borderTop: "1px solid var(--raised)", paddingTop: 8, marginTop: 8, fontSize: 13 }}>
                      <strong style={{ color: "var(--danger)" }}>{assetMap[d.asset_id]?.name || d.asset_id}</strong> — {d.reasons.join("; ")}
                    </div>
                  ))
                )}
              </section>

              <section style={cardStyle}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12, flexWrap: "wrap", gap: 8 }}>
                  <h3 style={{ margin: 0, fontSize: 15 }}>Compromise Sweep</h3>
                  {!auditorMode && (
                    <div style={{ display: "flex", gap: 6 }}>
                      <button onClick={() => runSweep()} disabled={busy} style={primaryBtnStyle}>Run Sweep</button>
                      <button onClick={() => runSweep("web-canary-01")} disabled={busy} style={secondaryBtnStyle}>Simulate IOC</button>
                    </div>
                  )}
                </div>
                {sweeps.slice(0, 6).map((s) => (
                  <div key={s.id} style={{ borderTop: "1px solid var(--raised)", paddingTop: 8, marginTop: 8, fontSize: 13, display: "flex", justifyContent: "space-between" }}>
                    <span><strong>{s.asset_name}</strong></span>
                    <span style={{ color: s.status === "no_indicators_found" ? "var(--ok)" : "var(--danger)", fontWeight: 600 }}>
                      {s.status === "no_indicators_found" ? "NO INDICATORS FOUND" : s.status.toUpperCase()}
                    </span>
                  </div>
                ))}
                {sweeps.length === 0 && <p style={{ color: "var(--muted)", margin: 0, fontSize: 13 }}>No compromise sweeps run yet.</p>}
              </section>
            </div>
          </div>
        )}

        {/* SECTION 4: RULES & EVIDENCE */}
        {section === "evidence" && (
          <div style={{ display: "grid", gap: 16 }}>
            <section style={cardStyle}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12, flexWrap: "wrap", gap: 8 }}>
                <h2 style={{ margin: 0, fontSize: 16, fontWeight: 600 }}>Loaded Rules &amp; Batch Actions</h2>
                <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                  <select
                    value={approvedRule}
                    onChange={(e) => setSelectedRule(e.target.value)}
                    style={{ ...inputStyle, padding: "6px 10px" }}
                  >
                    {rules.map((r) => (
                      <option key={r.rule_id} value={r.rule_id}>
                        Export: {r.rule_id}
                      </option>
                    ))}
                  </select>
                  {!auditorMode && (
                    <>
                      <button onClick={runBatchApprove} disabled={busy} style={secondaryBtnStyle}>
                        Approve {checkedRules.length ? `Selected (${checkedRules.length})` : "All Passing"}
                      </button>
                      <button onClick={runBatchScan} disabled={busy} style={secondaryBtnStyle}>
                        Scan {checkedRules.length ? `Group (${checkedRules.length})` : "All Approved"}
                      </button>
                      <button onClick={() => runBatchApply("mitigate")} disabled={busy} style={secondaryBtnStyle}>
                        Batch Mitigate (Dry-Run)
                      </button>
                      <button onClick={autoSyncRules} disabled={busy} style={primaryBtnStyle}>
                        Auto-Sync Rules
                      </button>
                    </>
                  )}
                </div>
              </div>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--raised)", textAlign: "left", color: "var(--muted)" }}>
                    <th style={{ padding: "8px", width: 32 }}>
                      <input
                        type="checkbox"
                        checked={rules.length > 0 && checkedRules.length === rules.length}
                        onChange={(e) => setCheckedRules(e.target.checked ? rules.map((r) => r.rule_id) : [])}
                      />
                    </th>
                    <th style={{ padding: "8px" }}>Rule ID</th>
                    <th style={{ padding: "8px" }}>Source</th>
                    <th style={{ padding: "8px" }}>Fixture Tests</th>
                    <th style={{ padding: "8px" }}>Status</th>
                    <th style={{ padding: "8px" }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r) => {
                    const isChecked = checkedRules.includes(r.rule_id);
                    return (
                      <tr key={r.id} style={{ borderBottom: "1px solid var(--raised)" }}>
                        <td style={{ padding: "8px" }}>
                          <input
                            type="checkbox"
                            checked={isChecked}
                            onChange={(e) =>
                              setCheckedRules(
                                e.target.checked ? [...checkedRules, r.rule_id] : checkedRules.filter((id) => id !== r.rule_id)
                              )
                            }
                          />
                        </td>
                        <td style={{ padding: "8px", fontWeight: 600 }}>{r.rule_id}</td>
                        <td style={{ padding: "8px", color: "var(--muted)" }}>{r.drafted_by_ai ? "AI Drafted" : "YAML / Auto-Gen"}</td>
                        <td style={{ padding: "8px", color: r.fixture_passed ? "var(--ok)" : "var(--danger)", fontWeight: 600 }}>
                          {r.fixture_passed ? "PASSED" : "FAILED"}
                        </td>
                        <td style={{ padding: "8px" }}>{r.approved ? "Approved" : "Pending Approval"}</td>
                        <td style={{ padding: "8px" }}>
                          <div style={{ display: "flex", gap: 6 }}>
                            <button onClick={() => openRuleDrawer(r.rule_id)} style={secondaryBtnStyle}>Inspect</button>
                            {!r.approved && !auditorMode && (
                              <button onClick={() => approveRule(r.rule_id)} style={primaryBtnStyle}>
                                Approve
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </section>

            {!auditorMode && (
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
                <form onSubmit={handleAutoGen} style={cardStyle}>
                  <h3 style={{ marginTop: 0, fontSize: 15 }}>Auto-Generate Rule (All OSes & Ecosystems)</h3>
                  <div style={{ display: "grid", gap: 8 }}>
                    <input value={genAdvId} onChange={(e) => setGenAdvId(e.target.value)} placeholder="Advisory ID" style={inputStyle} />
                    <input value={genPkg} onChange={(e) => setGenPkg(e.target.value)} placeholder="Package" style={inputStyle} />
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
                    <button type="submit" disabled={busy} style={primaryBtnStyle}>Generate & Run Fixture Tests</button>
                  </div>
                </form>

                <form onSubmit={handleAiDraft} style={cardStyle}>
                  <h3 style={{ marginTop: 0, fontSize: 15 }}>AI Rule Drafter (With Citations)</h3>
                  <div style={{ display: "grid", gap: 8 }}>
                    <input value={aiAdvId} onChange={(e) => setAiAdvId(e.target.value)} placeholder="Advisory ID" style={inputStyle} />
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                      <input value={aiPkg} onChange={(e) => setAiPkg(e.target.value)} placeholder="Package" style={inputStyle} />
                      <input value={aiOs} onChange={(e) => setAiOs(e.target.value)} placeholder="OS" style={inputStyle} />
                    </div>
                    <input value={aiVer} onChange={(e) => setAiVer(e.target.value)} placeholder="Fixed version" style={inputStyle} />
                    <textarea value={aiText} onChange={(e) => setAiText(e.target.value)} rows={2} style={inputStyle} />
                    <button type="submit" disabled={busy} style={primaryBtnStyle}>Draft Rule From Advisory Text</button>
                  </div>
                </form>
              </div>
            )}

            <section style={cardStyle}>
              <h2 style={{ marginTop: 0, fontSize: 16 }}>Tamper-Evident Hash-Chained Ledger</h2>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--raised)", textAlign: "left", color: "var(--muted)" }}>
                    <th style={{ padding: "8px" }}>#</th>
                    <th style={{ padding: "8px" }}>Event</th>
                    <th style={{ padding: "8px" }}>Subject</th>
                    <th style={{ padding: "8px" }}>Record Hash (SHA-256)</th>
                    <th style={{ padding: "8px" }}>Prev Hash</th>
                  </tr>
                </thead>
                <tbody>
                  {records.map((r) => (
                    <tr key={r.sequence} style={{ borderBottom: "1px solid var(--raised)" }}>
                      <td style={{ padding: "8px" }}>{r.sequence}</td>
                      <td style={{ padding: "8px", fontWeight: 600 }}>{r.event_type}</td>
                      <td style={{ padding: "8px" }}>{r.subject_id}</td>
                      <td style={{ padding: "8px", fontFamily: "monospace", color: "var(--accent)" }}>{r.record_hash.slice(0, 16)}…</td>
                      <td style={{ padding: "8px", fontFamily: "monospace", color: "var(--muted)" }}>{r.prev_hash.slice(0, 16)}…</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          </div>
        )}
      {/* Styled Modals (replaces native browser prompt/confirm) */}
      {showVersionModal && (
        <div style={modalBackdropStyle} onClick={() => setShowVersionModal(false)}>
          <div style={modalCardStyle} onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: "0 0 6px", fontSize: 17 }}>Set Package Versions ({discOs})</h3>
            <p style={{ margin: "0 0 14px", fontSize: 13, color: "var(--muted)" }}>
              Enter installed versions for exact CVE matching, or leave blank to label as Potentially Affected.
            </p>
            <div style={{ display: "grid", gap: 10, maxHeight: 280, overflowY: "auto", marginBottom: 16 }}>
              {discPackages.map((pkg) => (
                <div key={pkg} style={{ display: "grid", gridTemplateColumns: "1fr 1.4fr", gap: 10, alignItems: "center" }}>
                  <strong style={{ fontSize: 13 }}>{pkg}</strong>
                  <input
                    value={discPkgVersions[pkg] || ""}
                    onChange={(e) => setDiscPkgVersions({ ...discPkgVersions, [pkg]: e.target.value })}
                    placeholder="e.g. 1.24.0 (optional)"
                    style={inputStyle}
                  />
                </div>
              ))}
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button onClick={() => setShowVersionModal(false)} style={secondaryBtnStyle}>Cancel</button>
              <button
                onClick={() => {
                  setShowVersionModal(false);
                  runDiscovery(false);
                }}
                style={primaryBtnStyle}
              >
                Apply &amp; Match CVEs
              </button>
            </div>
          </div>
        </div>
      )}

      {showDowntimeModal && runbook && (
        <div style={modalBackdropStyle} onClick={() => setShowDowntimeModal(false)}>
          <div style={modalCardStyle} onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: "0 0 6px", fontSize: 17, color: "var(--warn)" }}>
              Downtime Warning ({runbook.highest_downtime_risk})
            </h3>
            <p style={{ margin: "0 0 14px", fontSize: 13, color: "var(--muted)", lineHeight: 1.5 }}>
              Patching <strong>{runbook.rule_id}</strong> may cause brief service interruption. You can proceed canary-first or switch to zero-downtime config mitigation.
            </p>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, flexWrap: "wrap" }}>
              <button onClick={() => setShowDowntimeModal(false)} style={secondaryBtnStyle}>Cancel</button>
              <button
                onClick={() => {
                  setRemediateMode("mitigate");
                  setShowDowntimeModal(false);
                }}
                style={secondaryBtnStyle}
              >
                Switch to Mitigate (No Downtime)
              </button>
              <button onClick={executeApplyRemediation} style={primaryBtnStyle}>
                Proceed Canary-First
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Focused Rule & Verify Slide-Over Drawer */}
      {drawerRule && (
        <div style={modalBackdropStyle} onClick={() => setDrawerRule(null)}>
          <div
            style={{ ...modalCardStyle, maxWidth: 640, maxHeight: "88vh", overflowY: "auto" }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
              <div>
                <h3 style={{ margin: 0, fontSize: 17 }}>Rule &amp; Verify: {drawerRule.rule_id}</h3>
                <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 2 }}>
                  Status: <strong>{drawerRule.status}</strong> · Fixtures:{" "}
                  <strong style={{ color: drawerRule.fixture_passed ? "var(--ok)" : "var(--danger)" }}>
                    {drawerRule.fixture_passed ? "PASSED" : "FAILED"}
                  </strong>
                </div>
              </div>
              <button onClick={() => setDrawerRule(null)} style={secondaryBtnStyle}>Close</button>
            </div>

            {drawerRule.citations && drawerRule.citations.length > 0 && (
              <div style={{ background: "var(--code-bg)", border: "1px solid var(--raised)", borderRadius: 8, padding: 10, marginBottom: 12, fontSize: 12 }}>
                <strong>Citations:</strong>
                {drawerRule.citations.map((c, idx) => (
                  <div key={idx} style={{ marginTop: 4, color: "var(--muted)" }}>
                    "{c.sentence}" → <code>{c.condition}</code>
                  </div>
                ))}
              </div>
            )}

            <textarea
              value={drawerYaml}
              onChange={(e) => setDrawerYaml(e.target.value)}
              rows={12}
              style={{ ...inputStyle, width: "100%", fontFamily: "monospace", fontSize: 12, marginBottom: 10 }}
            />

            {drawerTestMsg && (
              <div style={{ background: "var(--code-bg)", border: "1px solid var(--raised)", borderRadius: 8, padding: 8, marginBottom: 10, fontSize: 12 }}>
                {drawerTestMsg}
              </div>
            )}

            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", justifyContent: "flex-end" }}>
              {!auditorMode && (
                <>
                  <button
                    onClick={async () => {
                      await fetch(`${API_BASE}/api/rules/${drawerRule.rule_id}`, {
                        method: "PUT",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ yaml_content: drawerYaml }),
                      });
                      const tr = await fetch(`${API_BASE}/api/rules/${drawerRule.rule_id}/test`, { method: "POST" }).then((x) => x.json());
                      setDrawerTestMsg(`Saved & tested: ${tr.passed ? "PASSED" : "FAILED"} (${(tr.details || []).join("; ")})`);
                      await refresh();
                    }}
                    style={secondaryBtnStyle}
                  >
                    Save &amp; Test Fixtures
                  </button>
                  <button
                    onClick={async () => {
                      const vr = await fetch(`${API_BASE}/api/rules/${drawerRule.rule_id}/verify-container`, { method: "POST" }).then((x) => x.json());
                      setDrawerTestMsg(`Verification Tier: ${vr.verification_tier} (${vr.container_image})`);
                    }}
                    style={secondaryBtnStyle}
                  >
                    Container Verify
                  </button>
                  {discAsset && (
                    <button
                      onClick={async () => {
                        const res = await fetch(`${API_BASE}/api/rules/${drawerRule.rule_id}/verify-now?asset_name=${encodeURIComponent(discAsset)}`, { method: "POST" }).then((x) => x.json());
                        setDrawerTestMsg(`Verify Now (${res.asset}): ${res.state} — ${(res.reasons || []).join("; ")}`);
                        await refresh();
                      }}
                      style={secondaryBtnStyle}
                    >
                      Verify on {discAsset}
                    </button>
                  )}
                  <button
                    onClick={async () => {
                      await approveRule(drawerRule.rule_id);
                      await openRuleDrawer(drawerRule.rule_id);
                    }}
                    style={primaryBtnStyle}
                  >
                    Approve Rule
                  </button>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {editingAsset && (
        <div style={modalBackdropStyle} onClick={() => setEditingAsset(null)}>
          <form style={modalCardStyle} onSubmit={saveEditedAsset} onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: "0 0 12px", fontSize: 17 }}>Edit Server / Repo</h3>
            <div style={{ display: "grid", gap: 8, marginBottom: 14 }}>
              <input
                value={editingAsset.name}
                onChange={(e) => setEditingAsset({ ...editingAsset, name: e.target.value })}
                placeholder="Name"
                style={inputStyle}
              />
              <select
                value={editingAsset.asset_type}
                onChange={(e) => setEditingAsset({ ...editingAsset, asset_type: e.target.value })}
                style={inputStyle}
              >
                <option value="host">SSH Host</option>
                <option value="repo">Git / App Repo</option>
              </select>
              <input
                value={editingAsset.os_id || ""}
                onChange={(e) => setEditingAsset({ ...editingAsset, os_id: e.target.value })}
                placeholder="OS (e.g. ubuntu-24.04)"
                style={inputStyle}
              />
              {editingAsset.asset_type === "host" ? (
                <>
                  <input
                    value={editingAsset.host || ""}
                    onChange={(e) => setEditingAsset({ ...editingAsset, host: e.target.value })}
                    placeholder="IP, DNS, or SSH alias"
                    style={inputStyle}
                  />
                  <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 8 }}>
                    <input
                      value={editingAsset.ssh_user || ""}
                      onChange={(e) => setEditingAsset({ ...editingAsset, ssh_user: e.target.value })}
                      placeholder="SSH user"
                      style={inputStyle}
                    />
                    <input
                      type="number"
                      value={editingAsset.ssh_port || 22}
                      onChange={(e) => setEditingAsset({ ...editingAsset, ssh_port: Number(e.target.value) })}
                      placeholder="Port"
                      style={inputStyle}
                    />
                  </div>
                </>
              ) : (
                <input
                  value={editingAsset.repo_path || ""}
                  onChange={(e) => setEditingAsset({ ...editingAsset, repo_path: e.target.value })}
                  placeholder="Repo path"
                  style={inputStyle}
                />
              )}
              <label style={{ fontSize: 13, display: "flex", alignItems: "center", gap: 6 }}>
                <input
                  type="checkbox"
                  checked={editingAsset.is_canary}
                  onChange={(e) => setEditingAsset({ ...editingAsset, is_canary: e.target.checked })}
                />
                Mark as Canary Host (fix this host first)
              </label>
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" onClick={() => setEditingAsset(null)} style={secondaryBtnStyle}>Cancel</button>
              <button type="submit" style={primaryBtnStyle}>Save Changes</button>
            </div>
          </form>
        </div>
      )}

      {deletingAsset && (
        <div style={modalBackdropStyle} onClick={() => setDeletingAsset(null)}>
          <div style={modalCardStyle} onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: "0 0 8px", fontSize: 17, color: "var(--danger)" }}>Delete {deletingAsset.name}?</h3>
            <p style={{ margin: "0 0 16px", fontSize: 13, color: "var(--muted)" }}>
              This will remove <strong>{deletingAsset.name}</strong> and its scan results from your inventory. Signed evidence ledger records remain intact.
            </p>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button onClick={() => setDeletingAsset(null)} style={secondaryBtnStyle}>Cancel</button>
              <button onClick={confirmDeleteAsset} style={{ ...primaryBtnStyle, background: "var(--danger)" }}>Delete</button>
            </div>
          </div>
        </div>
      )}
      {showSettingsModal && (
        <div style={modalBackdropStyle} onClick={() => setShowSettingsModal(false)}>
          <div style={{ ...modalCardStyle, maxWidth: 620, maxHeight: "88vh", overflowY: "auto" }} onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
              <h3 style={{ margin: 0, fontSize: 17 }}>Settings &amp; Feed Freshness</h3>
              <div style={{ display: "flex", gap: 8 }}>
                {!auditorMode && (
                  <button onClick={syncAllFeedsNow} disabled={busy} style={primaryBtnStyle}>
                    {busy ? "Syncing..." : "Sync All Feeds Now"}
                  </button>
                )}
                <button onClick={() => setShowSettingsModal(false)} style={secondaryBtnStyle}>Close</button>
              </div>
            </div>

            <div style={{ marginBottom: 16 }}>
              <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 8 }}>Vulnerability Feeds</div>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--raised)", textAlign: "left", color: "var(--muted)" }}>
                    <th style={{ padding: "6px" }}>Source</th>
                    <th style={{ padding: "6px" }}>Status</th>
                    <th style={{ padding: "6px" }}>Records</th>
                    <th style={{ padding: "6px" }}>Last Synced</th>
                  </tr>
                </thead>
                <tbody>
                  {feedStatuses.map((f) => (
                    <tr key={f.source} style={{ borderBottom: "1px solid var(--raised)" }}>
                      <td style={{ padding: "6px", fontWeight: 600 }}>{f.source}</td>
                      <td style={{ padding: "6px", color: f.status === "ok" ? "var(--ok)" : "var(--danger)" }}>{f.status}</td>
                      <td style={{ padding: "6px" }}>{f.records_synced}</td>
                      <td style={{ padding: "6px", color: "var(--muted)" }}>
                        {f.last_synced_at ? new Date(f.last_synced_at).toLocaleString() : "Never"}
                      </td>
                    </tr>
                  ))}
                  {feedStatuses.length === 0 && (
                    <tr><td colSpan={4} style={{ padding: 10, color: "var(--muted)" }}>No sync runs recorded yet. Click Sync All Feeds Now.</td></tr>
                  )}
                </tbody>
              </table>
            </div>

            {settingsStatus && (
              <div style={{ background: "var(--code-bg)", border: "1px solid var(--raised)", borderRadius: 8, padding: 12, fontSize: 12, marginBottom: 14 }}>
                <div><strong>NVD Key:</strong> {String(settingsStatus.nvd_api_key)}</div>
                <div><strong>GitHub Token:</strong> {String(settingsStatus.github_token)}</div>
                <div><strong>LLM Drafter Key:</strong> {String(settingsStatus.llm_api_key)}</div>
                <div><strong>Drift Scheduler Interval:</strong> {String(settingsStatus.drift_interval_seconds)}s</div>
                <div><strong>Slack Webhook:</strong> {settingsStatus.slack_webhook_configured ? "Configured" : "Not set"}</div>
              </div>
            )}

            {!auditorMode && (
              <form onSubmit={saveSlackConfig} style={{ display: "flex", gap: 8 }}>
                <input
                  value={slackUrl}
                  onChange={(e) => setSlackUrl(e.target.value)}
                  placeholder="https://hooks.slack.com/services/... (optional)"
                  style={{ ...inputStyle, flex: 1 }}
                />
                <button type="submit" style={primaryBtnStyle}>Save Slack Webhook</button>
              </form>
            )}
          </div>
        </div>
      )}

      {riskVerdict && (
        <div style={modalBackdropStyle} onClick={() => setRiskVerdict(null)}>
          <form style={modalCardStyle} onSubmit={submitRiskAcceptance} onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: "0 0 8px", fontSize: 17 }}>Record Risk Acceptance</h3>
            <p style={{ margin: "0 0 12px", fontSize: 13, color: "var(--muted)" }}>
              Document a compensating control for <strong>{riskVerdict.rule_id}</strong>. It will automatically reopen when expired.
            </p>
            <div style={{ display: "grid", gap: 8, marginBottom: 14 }}>
              <input value={riskOwner} onChange={(e) => setRiskOwner(e.target.value)} placeholder="Owner (e.g. sec-lead)" style={inputStyle} />
              <textarea value={riskReason} onChange={(e) => setRiskReason(e.target.value)} rows={3} placeholder="Compensating control / justification" style={inputStyle} />
              <input type="number" value={riskDays} onChange={(e) => setRiskDays(Number(e.target.value))} placeholder="Expires in days (e.g. 30)" style={inputStyle} />
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" onClick={() => setRiskVerdict(null)} style={secondaryBtnStyle}>Cancel</button>
              <button type="submit" style={primaryBtnStyle}>Save Risk Acceptance</button>
            </div>
          </form>
        </div>
      )}
      </main>
    </div>
  );
}

function FactsView({ facts }: { facts: Record<string, unknown> }) {
  const [showRaw, setShowRaw] = useState(false);
  const configText = typeof facts.config_text === "string" ? facts.config_text : null;
  const activeServices = Array.isArray(facts.active_services) ? (facts.active_services as string[]) : null;
  const usedSymbols = Array.isArray(facts.used_symbols) ? (facts.used_symbols as string[]) : null;
  const collectionError = typeof facts.collection_error === "string" ? facts.collection_error : null;

  return (
    <div style={{ display: "grid", gap: 12 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <strong style={{ fontSize: 13 }}>Collected Host / Repo Facts</strong>
        <button onClick={() => setShowRaw(!showRaw)} style={secondaryBtnStyle}>
          {showRaw ? "Structured View" : "Raw JSON"}
        </button>
      </div>

      {showRaw ? (
        <pre style={{ margin: 0, fontSize: 12, whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: 280, overflowY: "auto", background: "var(--surface)", padding: 12, borderRadius: 8, border: "1px solid var(--raised)" }}>
          {JSON.stringify(facts, null, 2)}
        </pre>
      ) : (
        <>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 10 }}>
            <FactField label="Asset Type" value={String(facts.asset_type ?? "—")} />
            <FactField label="Operating System" value={String(facts.os_id ?? "—")} />
            <FactField label="Package Present" value={facts.package_present === true ? "Yes" : facts.package_present === false ? "No" : "—"} />
            <FactField label="Installed Version" value={String(facts.package_version ?? "—")} mono />
          </div>

          {collectionError && (
            <div style={{ background: "rgba(220, 38, 38, 0.12)", color: "var(--danger)", padding: "8px 12px", borderRadius: 8, fontSize: 13 }}>
              <strong>Collection Error:</strong> {collectionError}
            </div>
          )}

          {activeServices && activeServices.length > 0 && (
            <div style={{ fontSize: 13 }}>
              <span style={{ color: "var(--muted)", marginRight: 8 }}>Active Services:</span>
              {activeServices.map((s) => (
                <span key={s} style={{ background: "var(--surface)", border: "1px solid var(--raised)", padding: "2px 8px", borderRadius: 6, marginRight: 6, fontSize: 12 }}>
                  {s}
                </span>
              ))}
            </div>
          )}

          {usedSymbols && usedSymbols.length > 0 && (
            <div style={{ fontSize: 13 }}>
              <span style={{ color: "var(--muted)", marginRight: 8 }}>Reachable Symbols:</span>
              {usedSymbols.map((s) => (
                <code key={s} style={{ background: "var(--surface)", border: "1px solid var(--raised)", padding: "2px 8px", borderRadius: 6, marginRight: 6, fontSize: 12 }}>
                  {s}
                </code>
              ))}
            </div>
          )}

          {configText && (
            <div>
              <div style={{ fontSize: 12, color: "var(--muted)", marginBottom: 4 }}>Effective Configuration</div>
              <pre style={{ margin: 0, fontSize: 12, lineHeight: 1.5, whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: 240, overflowY: "auto", background: "var(--surface)", padding: 12, borderRadius: 8, border: "1px solid var(--raised)" }}>
                {configText}
              </pre>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function FactField({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div style={{ background: "var(--surface)", border: "1px solid var(--raised)", borderRadius: 8, padding: "8px 10px" }}>
      <div style={{ fontSize: 11, color: "var(--muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>{label}</div>
      <div style={{ fontSize: 13, fontWeight: 600, marginTop: 3, fontFamily: mono ? "monospace" : "inherit" }}>{value}</div>
    </div>
  );
}

function KpiCard({ label, value, accent }: { label: string; value: string; accent: string }) {
  return (
    <div style={{ background: "var(--surface)", border: "1px solid var(--raised)", borderRadius: 12, padding: 18 }}>
      <div style={{ color: "var(--muted)", fontSize: 12, textTransform: "uppercase", letterSpacing: "0.04em" }}>{label}</div>
      <div style={{ fontSize: 22, fontWeight: 700, marginTop: 6, color: accent, fontVariantNumeric: "tabular-nums" }}>{value}</div>
    </div>
  );
}

const cardStyle: React.CSSProperties = {
  background: "var(--surface)",
  border: "1px solid var(--raised)",
  borderRadius: 12,
  padding: 20,
};

const inputStyle: React.CSSProperties = {
  background: "var(--input-bg)",
  color: "var(--text)",
  border: "1px solid var(--raised)",
  borderRadius: 8,
  padding: "9px 11px",
  fontSize: 13,
};

const secondaryBtnStyle: React.CSSProperties = {
  background: "var(--surface)",
  color: "var(--text)",
  padding: "8px 13px",
  borderRadius: 8,
  textDecoration: "none",
  fontWeight: 600,
  fontSize: 13,
  border: "1px solid var(--raised)",
  cursor: "pointer",
  textAlign: "center",
};

const primaryBtnStyle: React.CSSProperties = {
  background: "var(--accent)",
  color: "var(--accent-text)",
  border: "none",
  padding: "9px 14px",
  borderRadius: 8,
  cursor: "pointer",
  fontWeight: 600,
  fontSize: 13,
};

const modalBackdropStyle: React.CSSProperties = {
  position: "fixed",
  inset: 0,
  background: "rgba(0, 0, 0, 0.55)",
  backdropFilter: "blur(4px)",
  display: "flex",
  alignItems: "center",
  justifyContent: "center",
  zIndex: 100,
  padding: 20,
};

const modalCardStyle: React.CSSProperties = {
  background: "var(--surface)",
  color: "var(--text)",
  border: "1px solid var(--raised)",
  borderRadius: 14,
  padding: 22,
  width: "100%",
  maxWidth: 460,
  boxShadow: "0 20px 45px rgba(0, 0, 0, 0.25)",
};
