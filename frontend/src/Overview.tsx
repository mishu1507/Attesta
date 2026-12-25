import { useEffect, useState } from "react";
import "./overview.css";
import Posture, {type Assessment} from "./Posture";
import Protection, {type ProtectionReport} from "./Protection";
import HealthDigest, {type Digest} from "./HealthDigest";

type Result = {time:string; id:string};
type Report = {
  assets:number; unassessed:number; verdicts:Record<string,number>; jobs:number;
  ledger:{valid:boolean;records:number;archived_untrusted:number};
  activity:{time:string;event:string;sequence:number}[];
  posture:Assessment|null;
  protection:ProtectionReport|null;
  health_digest?:Digest;
  malware: (Result & {flagged:number; scanned:number; status:string; trigger:string;hash_list_entries?:number}) | null;
  integrity: (Result & {status:string; counts:Record<string,number>}) | null;
  hardening: (Result & {counts:Record<string,number>}) | null;
  drill: (Result & {files:number;verified:boolean}) | null;
};

export default function Overview({base, history, reports}: {base:string;history?:()=>void;reports?:()=>void}) {
  const [data,setData] = useState<Report>();
  const [error,setError] = useState(false);
  const [revision,refresh] = useState(0);
  const [loading,setLoading] = useState(true);
  const [live,setLive] = useState(()=>localStorage.getItem("attesta_refresh")==="on");
  useEffect(()=>{localStorage.setItem("attesta_refresh",live?"on":"off");},[live]);
  useEffect(()=>{
    if (!live || loading) return;
    const timer = window.setInterval(()=>{if(!document.hidden) refresh(n=>n+1);},30000);
    return ()=>window.clearInterval(timer);
  },[live,loading]);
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
    ["YARA file scan",m,m && (m.flagged+" flagged / "+m.scanned+" scanned · "+m.status+(m.hash_list_entries?" · "+m.hash_list_entries+" local hashes":"")),m && (m.flagged || m.status==="incomplete"),"attesta malware scan PATH"],
    ["File integrity",i,i && (i.status+" · "+Object.values(i.counts).reduce((a,b)=>a+b,0)+" changes"),i && i.status!=="unchanged","attesta integrity baseline PATH"],
    ["Linux hardening",h,h && ((h.counts.fail||0)+" failed · "+(h.counts.unknown||0)+" unknown"),h && (h.counts.fail||h.counts.unknown),"attesta hardening assess"],
    ["Recovery drill",d,d && (d.files+" files · "+(d.verified?"verified":"review required")),d && !d.verified,"attesta recovery drill SNAPSHOT_ID"]
  ] as const;
  const attention = [
    v.exposed && v.exposed+" exposed verdicts",
    v.unknown && v.unknown+" unresolved verdicts",
    data.unassessed && data.unassessed+" assets without verdicts",
    m?.flagged && m.flagged+" files flagged",
    m?.status==="incomplete" && "File scan incomplete",
    i && i.status!=="unchanged" && "Review file integrity",
    h?.counts.fail && h.counts.fail+" hardening failures",
    h?.counts.unknown && h.counts.unknown+" checks without evidence",
    d && !d.verified && "Review recovery drill"
  ].filter(Boolean);
  return <section className="overview">
    <div className="ov-line"><strong>Local assessments</strong><label><input type="checkbox" checked={live} onChange={e=>setLive(e.target.checked)}/> Refresh every 30s</label><div className="ov-line">{reports && <button onClick={reports}>Open reports</button>} {history && <button onClick={history}>View history</button>} {reload}</div></div>
    {!l.valid && <article role="alert" className="ov-alert"><strong>Evidence verification failed</strong><p>Treat all displayed results as untrusted. Check the original database and signing identity with <code>attesta doctor</code>.</p></article>}
    {!!attention.length && <article className="ov-alert"><strong>Needs attention</strong>
      <ul>{attention.map(text=><li key={String(text)}>{text}</li>)}</ul>
    </article>}
    {data.health_digest && <HealthDigest data={data.health_digest}/>}
    {l.archived_untrusted > 0 && <article role="status"><strong>Signing key replaced</strong>
      <p>{l.archived_untrusted} records from a revoked signer are archived and excluded from verified evidence. Reassess affected assets before relying on old results.</p>
    </article>}
    {!total && !m && !h && !i && !d && <article>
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
    {l.valid && data.posture && <Posture report={data.posture}/>}
    {l.valid && <Protection report={data.protection} live={live} enableLive={()=>setLive(true)}
      silences={data.health_digest?.silences}/>}
    <article><strong>Most recent result by check</strong>
      {rows.map(([name,item,summary,attention,command])=><div key={name} className="ov-result">
        <b>{name}</b>
        <span style={{color:!item?"var(--muted)":attention?"var(--accent)":"var(--text)"}}>{summary || "No record"}</span>
        {item?<small>{new Date(item.time).toLocaleString()}</small>:<code>{command}</code>}
      </div>)}
    </article>
    {!!data.activity?.length && <article><div className="ov-line"><strong>Evidence timeline</strong><small>Latest {data.activity.length} events</small></div>
      <ol className="ov-timeline">{data.activity.map(item=><li key={item.sequence}>
        <small>#{item.sequence}</small><b>{item.event.split("_").join(" ")}</b><small>{new Date(item.time).toLocaleString()}</small>
      </li>)}</ol>
    </article>}
  </section>;
}
