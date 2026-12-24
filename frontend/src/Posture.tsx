import { useState } from "react";

type Check = {
  id:string; severity:string; status:string; expected:unknown; observed:unknown; recommendation:string;
};
type Point = {time:string; passed:number; failed:number; unknown:number};
export type Assessment = {profile:string; total:number; checks:Check[]; trend:Point[]};

function display(value:unknown):string {
  if (Array.isArray(value)) return value.join(" or ");
  return value == null ? "Unavailable" : String(value);
}

function download(report:Assessment) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(report,null,2)], {type:"application/json"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = "attesta-hardening.json";
  link.click();
  window.setTimeout(()=>URL.revokeObjectURL(url),1000);
}

export default function Posture({report}:{report:Assessment}) {
  const [filter,setFilter] = useState("review");
  const [query,setQuery] = useState("");
  const [severity,setSeverity] = useState("all");
  const {trend,total,profile,checks} = report;
  const latest = trend[trend.length-1];
  const pct = (n:number)=>Math.floor(n*100/total);
  const known = latest.passed+latest.failed;
  const rank = (v:string)=>["fail","unknown","pass"].indexOf(v);
  const priority = (v:string)=>["high","medium","low"].indexOf(v);
  const results = checks.filter(c=>
    (filter==="all" || (filter==="review" ? c.status!=="pass" : c.status===filter)) &&
    (severity==="all" || c.severity===severity) &&
    (c.id+" "+c.recommendation).toLowerCase().includes(query.trim().toLowerCase())
  ).sort((a,b)=>rank(a.status)-rank(b.status) || priority(a.severity)-priority(b.severity));
  return <article className="posture">
    <div className="ov-line"><strong>Linux hardening</strong><small>{profile} · {new Date(latest.time).toLocaleString()}</small>
      <button onClick={()=>download(report)}>Download assessment JSON</button>
    </div>
    <div className="post-grid">
      <div className="post-ring" style={{background:"conic-gradient(var(--ok) "+pct(latest.passed)+"%,var(--raised) 0)"}}>
        <div><b>{known ? pct(latest.passed)+"%" : "—"}</b><small>Passed</small></div>
      </div>
      <div><b>{known} of {total} assessed · {pct(known)}% coverage</b>
        <div className="post-track" aria-hidden="true">
          <span style={{width:100*latest.passed/total+"%",background:"var(--ok)"}}/>
          <span style={{width:100*latest.failed/total+"%",background:"var(--danger)"}}/>
        </div>
        <div className="ov-key"><span>{latest.passed} passed</span><span>{latest.failed} failed</span><span>{latest.unknown} unknown</span></div>
      </div>
      <div><b>Recent assessments</b>
        {trend.length===1 ? <p>Run the same profile again to compare results.</p> :
          <div className="post-trend" aria-label="Pass rates, oldest to newest">{trend.map((point,index)=>
            <div key={index} title={new Date(point.time).toLocaleString()+" · "+point.passed+" passed · "+point.failed+" failed · "+point.unknown+" unknown"}>
              <span style={{height:100*point.passed/total+"%"}}/>
            </div>)}</div>}
      </div>
    </div>
    <details><summary>How these percentages work</summary>
      <p>Pass rate counts passed checks divided by all checks. Coverage counts passed and failed checks divided by all checks. Unknowns earn no credit. Results describe this Linux environment only.</p>
      <p>Comparable runs share a profile and check IDs within the last 12 assessments. They may use different configuration paths.</p>
      {trend.map((point,index)=><p key={index}>{new Date(point.time).toLocaleString()} · {point.passed} passed · {point.failed} failed · {point.unknown} unknown</p>)}
    </details>
    <div className="post-filters">
      <input type="search" aria-label="Search checks" placeholder="Search checks or advice" value={query} onChange={e=>setQuery(e.target.value)}/>
      <select aria-label="Check result" value={filter} onChange={e=>setFilter(e.target.value)}>
        <option value="review">Needs review</option><option value="fail">Failed</option><option value="unknown">Unknown</option>
        <option value="pass">Passed</option><option value="all">All checks</option>
      </select>
      <select aria-label="Check severity" value={severity} onChange={e=>setSeverity(e.target.value)}>
        <option value="all">All severities</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
      </select>
    </div>
    <small role="status">{results.length} matching checks</small>
    <div className="post-list">{results.map(c=><details key={c.id}>
      <summary><b className={"post-label "+c.status}>{c.status}</b> {c.id} · {c.severity}</summary>
      <p>Observed <code>{display(c.observed)}</code> · Expected <code>{display(c.expected)}</code></p>
      <p>{c.recommendation}</p>
    </details>)}</div>
    {!results.length && <p>No checks match these filters. <button onClick={()=>{setFilter("all");setSeverity("all");setQuery("");}}>Show all</button></p>}
  </article>;
}
