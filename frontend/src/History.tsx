import { useEffect, useState } from "react";
import RecoveryGuide, {type RecoveryEvent} from "./RecoveryGuide";

type FileEvent = {
  id: string; event: string; time: string; scanned: number; flagged: number;
  status: string; errors: number; rules: string[]; sha256?: string; reviewed?:number;
};

type IntegrityEvent = {
  sequence: number; time: string; baseline_id: string; event: string;
  status?: string; counts: Record<string,number>; errors: number;
};

type Baseline = {
  id: string; time: string; coverage: string; profile: string; counts: Record<string,number>;
  checks: {id: string; status: string; observed: unknown; expected: unknown;
    severity: string; recommendation: string}[];
};

type Run = {
  id: string; trigger: string; rule_id: string; started_at: string;
  status: string; failure?: string; requested_by?: string;
  summary: { counts?: Record<string, number>; source_run?: string };
};
type Finding = {id: string; asset: string; severity: string; state: string; reasons: string[]};

export default function History({base, canQueue}: {base: string; canQueue: boolean}) {
  const [recovery, setRecovery] = useState<RecoveryEvent[]>([]);
  const [integrity, setIntegrity] = useState<IntegrityEvent[]>([]);
  const [reports, setReports] = useState<Baseline[]>([]);
  const [fileEvents, setFileEvents] = useState<FileEvent[]>([]);
  const [vaultPage, setVaultPage] = useState(0);
  const [vault, setVault] = useState<{more:boolean;items:{id:string;time:string;state:string;sha256?:string}[]}>();
  const [vaultError,setVaultError] = useState(false);
  const [vaultFilter,setVaultFilter] = useState("");
  const [runs, setRuns] = useState<Run[]>([]);
  const [selected, select] = useState("");
  const [items, setItems] = useState<Finding[]>([]);
  const [message, setMessage] = useState("");
  const [revision, refresh] = useState(0);
  const [offset, setOffset] = useState(0);
  const [busy, setBusy] = useState(false);
  const pending = runs.some(r => ["queued", "running"].includes(r.status));

  useEffect(()=>{
    const controller = new AbortController();
    setVault(undefined);
    setVaultError(false);
    fetch(base+"/api/malware/quarantine?offset="+vaultPage*10,{signal:controller.signal,cache:"no-store"})
      .then(response=>{if(!response.ok) throw Error(); return response.json();})
      .then(data=>{if(!controller.signal.aborted) setVault(data);})
      .catch(()=>{if(!controller.signal.aborted) setVaultError(true);});
    return ()=>controller.abort();
  },[base,vaultPage,revision]);

  useEffect(() => {
    const controller = new AbortController();
    fetch(base + "/api/recovery/history", {signal: controller.signal})
      .then(r => { if (!r.ok) throw Error(); return r.json(); })
      .then(setRecovery).catch(() => { if (!controller.signal.aborted) setMessage("Cannot load recovery history."); });
    fetch(base + "/api/integrity/history", {signal: controller.signal})
      .then(r => { if (!r.ok) throw Error(); return r.json(); })
      .then(setIntegrity).catch(() => { if (!controller.signal.aborted) setMessage("Cannot load file integrity history."); });
    fetch(base + "/api/hardening/history", {signal: controller.signal})
      .then(r => { if (!r.ok) throw Error(); return r.json(); })
      .then(setReports).catch(() => { if (!controller.signal.aborted) setMessage("Cannot load hardening history."); });
    fetch(base + "/api/malware/history", {signal: controller.signal})
      .then(r => { if (!r.ok) throw Error(); return r.json(); })
      .then(setFileEvents).catch(() => { if (!controller.signal.aborted) setMessage("Cannot load file history."); });
    fetch(base + "/api/scans/history?limit=20&offset=" + offset, {signal: controller.signal})
      .then(r => { if (!r.ok) throw Error(); return r.json(); })
      .then(setRuns).catch(() => { if (!controller.signal.aborted) setMessage("Cannot load history."); });
    const timer = pending ? window.setTimeout(() => refresh(n => n + 1), 2000) : undefined;
    return () => { controller.abort(); clearTimeout(timer); };
  }, [base, revision, pending, offset]);

  useEffect(() => {
    setItems([]);
    if (!selected) return;
    const controller = new AbortController();
    fetch(base + "/api/findings?limit=200&run_id=" + selected, {signal: controller.signal})
      .then(r => { if (!r.ok) throw Error(); return r.json(); })
      .then(setItems).catch(() => { if (!controller.signal.aborted) setMessage("Cannot load findings."); });
    return () => controller.abort();
  }, [selected, base]);

  async function submit(id: string, cancel = false) {
    setBusy(true);
    try {
      const response = await fetch(base + "/api/jobs" + (cancel ? "/cancel" : ""), {
        method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({run_id: id})
      });
      const result = await response.json();
      setMessage(response.ok ? "Recheck " + result.status : result.detail);
      setOffset(0);
      refresh(n => n + 1);
    } catch { setMessage("Cannot reach the queue."); }
    finally { setBusy(false); }
  }

  return <section className="history" style={{background:"var(--surface, white)", color:"var(--text, #162434)", padding:20, borderRadius:12}}>
    <h2>Scan history</h2>
    <p>Offline rechecks use saved observations. They never contact a host or replace live findings.</p>
    <button onClick={() => refresh(n => n + 1)}>Refresh</button>
    <span role="status"> {message}</span>
    <h3>File integrity</h3>
    {!integrity.length && <p>Start with <code>attesta integrity baseline PATH</code>, review the inventory and approve it locally.</p>}
    {integrity.map(row => <article key={row.sequence} style={{padding: "10px 0", borderBottom: "1px solid #8798ab55", overflowWrap: "anywhere"}}>
      <strong>{row.status ?? (row.event === "integrity_proposal" ? "Baseline proposed" : "Baseline approved")}</strong>
      {" · "}{new Date(row.time).toLocaleString()} · <code>{row.baseline_id}</code>
      <div>{Object.entries(row.counts).map(([name,n]) => n + " " + name).join(" · ")}</div>
      {row.errors > 0 && <strong>{row.errors} unreadable or excluded entries</strong>}
    </article>)}
    <h3>Recovery activity</h3>
    <RecoveryGuide events={recovery}/>
    {!recovery.length && <p>Back up approved files locally with <code>attesta recovery backup BASELINE_ID RELATIVE_PATH</code>.</p>}
    {recovery.map(row => <article key={row.sequence} style={{padding: "10px 0", borderBottom: "1px solid #8798ab55", overflowWrap: "anywhere"}}>
      <strong>{row.event === "plan" ? "Preview only" : row.event.split("_").join(" ")}</strong>
      {" · "}{new Date(row.time).toLocaleString()} · <code>{row.id}</code>
      {row.verified === false && <div>Verification failed. Review the local recovery history before retrying.</div>}
    </article>)}
    <h3>Linux hardening</h3>
    {!reports.length && <p>Run <code>attesta hardening assess</code> on Linux with this database to record a baseline.</p>}
    {reports.map(report => <details key={report.id} style={{padding: "12px 0", borderBottom: "1px solid #8798ab55"}}>
      <summary style={{cursor: "pointer"}}>
        {new Date(report.time).toLocaleString()} · {report.profile} · {report.coverage} coverage
        <strong> · {report.counts.fail ?? 0} failed · {report.counts.unknown ?? 0} unknown · {report.counts.pass ?? 0} passed</strong>
      </summary>
      {["fail", "unknown", "pass"].map(state => report.checks.filter(row => row.status === state).map(row =>
        <article key={row.id} style={{padding: "10px 12px", overflowWrap: "anywhere"}}>
          <strong>{row.status.toUpperCase()} · {row.id}</strong> · {row.severity}
          <div>Observed {row.observed == null ? "unavailable" : String(row.observed)} · Expected {String(row.expected)}</div>
          {row.status !== "pass" && <div>{row.recommendation}</div>}
        </article>))}
    </details>)}
    <h3>Quarantine review</h3>
    <p>Last recorded action per item. Confirm the local vault and verify evidence before taking action. Files stay on the host.</p>
    {vaultError ? <p role="alert">Cannot load quarantine records.</p> : !vault ? <p>Loading quarantine…</p> :
      <>
        <div className="post-filters"><input aria-label="Filter quarantine page" placeholder="Filter this page by item ID, state or SHA-256" type="search" value={vaultFilter} onChange={e=>setVaultFilter(e.target.value)}/></div>
        {!vault.items.length && <p>No quarantine records on this page.</p>}
        {vault.items.filter(row=>[row.id,row.state,row.sha256].join(" ").includes(vaultFilter.toLowerCase().trim())).map(row=>
          <article key={row.id} style={{padding:"12px 0",overflowWrap:"anywhere",borderBottom:"1px solid var(--raised)"}}>
            <strong>{row.state.split("_").join(" ")}</strong> · {new Date(row.time).toLocaleString()}
            <div>Item <code>{row.id}</code></div>
            {row.sha256 && <div>SHA-256 <code>{row.sha256}</code></div>}
            {row.state.endsWith("_requested") && <p>Completion unconfirmed. Inspect the vault and source locally before retrying.</p>}
          </article>)}
        <button disabled={!vaultPage} onClick={()=>setVaultPage(n=>n-1)}>Newer items</button> Page {vaultPage+1} <button disabled={!vault.more} onClick={()=>setVaultPage(n=>n+1)}>Older items</button>
      </>}
    <details open={fileEvents.length > 0} style={{margin: "20px 0"}}>
      <summary style={{cursor: "pointer", fontWeight: 600}}>YARA · Recent file activity</summary>
      {!fileEvents.length && <p>Run <code>attesta malware scan PATH</code> locally with this database to record a file assessment.</p>}
      {fileEvents.map(event => <article key={event.event + event.id} style={{padding: "12px 0", borderBottom: "1px solid #8798ab55", overflowWrap: "anywhere"}}>
        <strong>{event.event === "malware_scan" ? "File scan" : event.event === "malware_restored" ? "Restored" : "Quarantined"}</strong>
        {" · "}{new Date(event.time).toLocaleString()} · <code>{event.id}</code>
        {event.status && <div>{event.status} · {event.scanned} scanned · {event.flagged} flagged · {event.reviewed||0} reviewed at scan time · {event.errors} errors</div>}
        {event.rules.length > 0 && <div>{event.rules.join(", ")}</div>}
        {event.sha256 && <code>SHA-256 {event.sha256}</code>}
      </article>)}
    </details>
    <h3>Vulnerability assessments</h3>
    {!runs.length && <p>No scans on this page.</p>}
    {runs.map(run => <article key={run.id} style={{padding:"16px 0", borderBottom:"1px solid #8798ab55"}}>
      <strong>{run.rule_id}</strong> · {run.trigger} · <b>{run.status}</b>
      <p>{new Date(run.started_at).toLocaleString()} · {run.id.slice(0,8)} {run.failure}</p>
      {run.summary.source_run && <p>Source {run.summary.source_run.slice(0,8)} · {Object.entries(run.summary.counts ?? {}).map(([k,v]) => k + " " + v).join(" / ")}</p>}
      {run.status === "completed" && !run.requested_by && <>
        <button onClick={() => select(selected === run.id ? "" : run.id)}>{selected === run.id ? "Hide" : "Findings"}</button>{" "}
        {canQueue && <button disabled={busy} onClick={() => submit(run.id)}>Recheck offline</button>}
      </>}
      {canQueue && run.status === "queued" && <button disabled={busy} onClick={() => submit(run.id,true)}>Cancel</button>}
      {selected === run.id && <div>
        {items.map(f => <p key={f.id}><strong>{f.asset}</strong> · {f.state} · Advisory severity {f.severity}<br/>{f.reasons.join(" ")}</p>)}
        {items.length === 200 && <small>Showing the first 200 observations. Use the findings API for additional pages.</small>}
      </div>}
    </article>)}
    <button disabled={!offset} onClick={() => setOffset(offset - 20)}>Newer</button>{" "}
    <button disabled={runs.length < 20} onClick={() => setOffset(offset + 20)}>Older</button>
  </section>;
}
