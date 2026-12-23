import { useEffect, useState } from "react";
import "./overview.css";

type Result = {time:string; id:string};
type Report = {
  assets:number; unassessed:number; verdicts:Record<string,number>; jobs:number;
  ledger:{valid:boolean;records:number;archived_untrusted:number};
  malware: (Result & {flagged:number; scanned:number; status:string; trigger:string}) | null;
  integrity: (Result & {status:string; counts:Record<string,number>}) | null;
  hardening: (Result & {counts:Record<string,number>}) | null;
  drill: (Result & {files:number;verified:boolean}) | null;
};

export default function Overview({base, history, reports}: {base:string;history?:()=>void;reports?:()=>void}) {
  const [data,setData] = useState<Report>();
  const [error,setError] = useState(false);
  const [revision,refresh] = useState(0);
  const [loading,setLoading] = useState(true);
  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    fetch(base+"/api/overview",{signal:controller.signal,cache:"no-store"})
      .then(r=>{if(!r.ok) throw Error(); return r.json();})
      .then(report=>{setData(report);setError(false);})
      .catch(()=>{if(!controller.signal.aborted) setError(true);})
      .finally(()=>{if(!controller.signal.aborted) setLoading(false);});
    return ()=>controller.abort();
  },[base,revision]);
  const reload = <button disabled={loading} onClick={()=>refresh(n=>n+1)}>{loading?"Checking…":"Refresh"}</button>;
  if(!data || error) return <section className="overview" role="status">{error?"Local overview unavailable. ":"Loading evidence… "}{reload}</section>;
  const {malware:m,integrity:i,hardening:h,drill:d,ledger:l,verdicts:v} = data;
  const total = Object.values(v).reduce((a,b)=>a+b,0);
  const groups = [
    ["Exposed",v.exposed||0,"danger"],["Unknown",v.unknown||0,"warn"],
    ["Patched",(v.patched||0)+(v.backport_patched||0),"ok"],
    ["Mitigated",v.mitigated_by_config||0,"accent"],["Not applicable",v.not_applicable||0,"muted"]
  ] as const;
  const rows = [
    ["YARA file scan",m,m && (m.flagged+" flagged / "+m.scanned+" scanned · "+m.status),m && (m.flagged || m.status==="incomplete"),"attesta malware scan PATH"],
    ["File integrity",i,i && (i.status+" · "+Object.values(i.counts).reduce((a,b)=>a+b,0)+" changes"),i && i.status!=="unchanged","attesta integrity baseline PATH"],
    ["Linux hardening",h,h && ((h.counts.fail||0)+" failed · "+(h.counts.unknown||0)+" unknown"),h && (h.counts.fail||h.counts.unknown),"attesta hardening assess"],
    ["Recovery drill",d,d && (d.files+" files · "+(d.verified?"verified":"review required")),d && !d.verified,"attesta recovery drill SNAPSHOT_ID"]
  ] as const;
  return <section className="overview">
    <div className="ov-line"><strong>Local assessments</strong><div>{reports && <button onClick={reports}>Open reports</button>} {history && <button onClick={history}>View history</button>} {reload}</div></div>
    {l.archived_untrusted > 0 && <article role="status"><strong>Signing key replaced</strong>
      <p>{l.archived_untrusted} records from a revoked signer are archived and excluded from verified evidence. Reassess affected assets before relying on old results.</p>
    </article>}
    {!total && <article>
      <strong>Start with a local assessment</strong>
      <ol style={{lineHeight:1.9}}>
        <li>From your Attesta working directory, run <code>attesta init</code> to check storage and starter rules.</li>
        <li>Choose a trusted folder and run <code>attesta malware scan PATH</code>. On Linux, run <code>attesta hardening assess</code> for host settings.</li>
        <li>Use the same database and signing identity for the CLI and dashboard. Refresh to see the latest results.</li>
      </ol>
      <small>To see vulnerability verdicts, add an asset and run an approved verification rule.</small>
    </article>}
    <div className="ov-cards">{[
      ["Registered assets",data.assets],["Without verdicts",data.unassessed],["Active jobs",data.jobs],
      ["Signed records",!l.valid?"Invalid chain":l.records?l.records+" verified":"Empty"]
    ].map(([label,value])=><article key={label}><small>{label}</small><b>{value}</b></article>)}</div>
    <article>
      <div className="ov-line"><strong>Latest vulnerability verdicts</strong><small>{total} asset and rule pairs</small></div>
      {total ? <><div className="ov-bar">{groups.map(([label,count,color])=><span key={label} style={{width:100*count/total+"%",background:"var(--"+color+")"}} />)}</div>
      <div className="ov-key">{groups.map(([label,count,color])=><span key={label}><i style={{background:"var(--"+color+")"}}/>{label} <strong>{count}</strong></span>)}</div></> :
      <p>No vulnerability assessments recorded yet.</p>}
    </article>
    <article><strong>Most recent result by check</strong>
      {rows.map(([name,item,summary,attention,command])=><div key={name} className="ov-result">
        <b>{name}</b>
        <span style={{color:!item?"var(--muted)":attention?"var(--accent)":"var(--text)"}}>{summary || "No record"}</span>
        {item?<small>{new Date(item.time).toLocaleString()}</small>:<code>{command}</code>}
      </div>)}
    </article>
  </section>;
}
