import { useEffect, useState } from "react";
import "./fleet.css";

type Sample = {
  sequence:number; completed:number; recurring:boolean;
  checks:Record<string,string>; metrics:Record<string,number>;
};
type Node = {
  name:string; group:string; environment:string; status:string;
  required:string[]; missing:string[]; max_age:number; history:Sample[];
};
const labels:Record<string,string> = {
  current:"Current", review:"Review", incomplete:"Incomplete", overdue:"Overdue", waiting:"Waiting", revoked:"Revoked"
};
const stamp = (sample:Sample)=>new Date(sample.completed*1000).toLocaleString();

function save(rows:Node[]) {
  const blob = new Blob([JSON.stringify({servers:rows}, null, 2)], {type:"application/json"});
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = "attesta-fleet.json";
  link.click();
  window.setTimeout(()=>URL.revokeObjectURL(link.href),1000);
}

function Server({node}:{node:Node}) {
  const recent = node.history[node.history.length-1];
  return <details className="fleet-node">
    <summary><span className="fleet-grid">
      <b>{node.name}</b>
      <span>{node.group} · {node.environment}</span>
      <span className={"fleet-state "+node.status}>{labels[node.status]}</span>
      <small>{recent?stamp(recent):"No report"}</small>
    </span></summary>
    <div className="fleet-details">
      <p>Required checks · {node.required.join(", ")} · Maximum age {Math.ceil(node.max_age/60)} min</p>
      {node.missing.length>0 && <p><b>Missing checks</b> · {node.missing.join(", ")}</p>}
      {recent && <>
        <div className="fleet-checks">{Object.entries(recent.checks).map(([name,value])=>
          <div key={name}><small>{name}</small><strong>{value}</strong></div>)}</div>
        <p>{Object.entries(recent.metrics).map(([name,count])=>count+" "+name.split("_").join(" ")).join(" · ")}</p>
        <h4>Recent signed reports</h4>
        {[...node.history].reverse().map(point=>
          <p key={point.sequence}><small>#{point.sequence} · {stamp(point)} · {point.recurring?"Scheduled":"One-time"}</small><br/>
            {Object.entries(point.checks).map(([k,v])=>k+" "+v).join(" · ")}</p>)}
      </>}
    </div>
  </details>;
}

export default function Fleet({base}:{base:string}) {
  const [nodes,setNodes] = useState<Node[]>();
  const [error,setError] = useState(false);
  const [revision,refresh] = useState(0);
  const [query,search] = useState("");
  const [group,setGroup] = useState("");
  const [env,setEnv] = useState("");
  const [status,setStatus] = useState("");
  const [page,setPage] = useState(0);
  const [auto,setAuto] = useState(false);

  useEffect(()=>{
    const controller = new AbortController();
    fetch(base+"/api/fleet",{signal:controller.signal,cache:"no-store"})
      .then(r=>{if(!r.ok) throw Error();return r.json();})
      .then(data=>{if(!controller.signal.aborted){setNodes(data.servers);setError(false);}})
      .catch(()=>{if(!controller.signal.aborted)setError(true);});
    return ()=>controller.abort();
  },[base,revision]);
  useEffect(()=>{
    if(!auto)return;
    const timer=window.setInterval(()=>{if(!document.hidden)refresh(n=>n+1);},60000);
    return ()=>window.clearInterval(timer);
  },[auto]);
  useEffect(()=>setPage(0),[query,group,env,status]);
  const reload = <button onClick={()=>refresh(n=>n+1)}>Refresh fleet</button>;
  if(error)return <section className="overview" role="alert">Fleet data unavailable. Verify access and the hub ledger. {reload}</section>;
  if(!nodes)return <p>Checking fleet evidence…</p>;
  if(!nodes.length)return <section className="overview"><article>
    <div className="ov-line"><strong>No enrolled servers</strong>{reload}</div>
    <p>Run a protection cycle on an authorized server and read its public identity with <code>attesta fleet identity</code>.</p>
    <p>Verify the fingerprint privately. On the hub, use <code>attesta fleet enroll NAME PUBLIC --group GROUP</code>, then import a signed report.</p>
    <small>Demo assets and SSH connections do not enroll servers automatically.</small>
  </article></section>;
  const scoped=nodes.filter(n=>(!group||n.group===group)&&(!env||n.environment===env)&&n.name.includes(query.toLowerCase().trim()));
  const visible=scoped.filter(n=>!status||n.status===status);
  const options=(key:"group"|"environment")=>[...new Set(nodes.map(n=>n[key]))].sort().map(v=><option key={v}>{v}</option>);
  return <section className="overview fleet">
    <article>
      <div className="ov-line"><strong>Fleet health</strong><label><input type="checkbox" checked={auto} onChange={e=>setAuto(e.target.checked)}/> Refresh every minute</label>
        {reload}<button disabled={!visible.length} onClick={()=>save(visible)}>Download filtered JSON</button>
      </div>
      <div className="post-filters">
        <input aria-label="Search servers" placeholder="Search server names" type="search" value={query} onChange={e=>search(e.target.value)}/>
        <select aria-label="Fleet group" value={group} onChange={e=>setGroup(e.target.value)}><option value="">All groups</option>{options("group")}</select>
        <select aria-label="Fleet environment" value={env} onChange={e=>setEnv(e.target.value)}><option value="">All environments</option>{options("environment")}</select>
      </div>
      <div className="fleet-counts">{Object.entries(labels).map(([key,label])=>
        <button key={key} aria-pressed={status===key} onClick={()=>setStatus(status===key?"":key)}>
          <span className={"fleet-state "+key}>{label}</span><b>{scoped.filter(n=>n.status===key).length}</b>
        </button>)}</div>
      <small>Current means the latest report meets the required check policy. It does not certify server security. Times use this browser’s clock zone.</small>
    </article>
    <article>
      <div className="ov-line"><strong aria-live="polite">{visible.length} of {nodes.length} servers</strong>
        <button onClick={()=>{search("");setEnv("");setGroup("");setStatus("");}}>Clear filters</button></div>
      {visible.slice(page*20,page*20+20).map(node=><Server key={node.name} node={node}/>)}
      {!visible.length && <p>No enrolled servers match this selection.</p>}
      {visible.length>20 && <div className="ov-line"><button disabled={!page} onClick={()=>setPage(page-1)}>Previous</button>
        Page {page+1} of {Math.ceil(visible.length/20)}<button disabled={(page+1)*20>=visible.length} onClick={()=>setPage(page+1)}>Next</button></div>}
    </article>
  </section>;
}
