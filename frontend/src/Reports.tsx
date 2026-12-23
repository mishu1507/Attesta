import {useEffect, useState} from "react";

type Row = {asset:string; rule_id:string; severity:string; state:string; observed_at:string; source:string; run_id:string};
type Filters = {search:string; severity:string; state:string; history:boolean};
const defaults: Filters = {search:"", severity:"", state:"", history:false};
const pageSize = 25;
const states = ["exposed","unknown","patched","backport_patched","mitigated_by_config","not_applicable"];
const label = (name:string) => name.split("_").join(" ");

export default function Reports({base}:{base:string}) {
  const [filters,setFilters] = useState(defaults);
  const [offset,setOffset] = useState(0);
  const [result,setResult] = useState<{total:number;rows:Row[]}>();
  const [error,setError] = useState("");
  const [notice,setNotice] = useState("");
  const [revision,reload] = useState(0);
  const params = new URLSearchParams({...filters, history:String(filters.history)}).toString();
  const url = base+"/api/reports/findings?"+params;
  function change(next:Partial<Filters>) {
    setFilters(old=>({...old,...next}));
    setOffset(0);
    setNotice("");
  }
  useEffect(()=>{
    const controller = new AbortController();
    setResult(undefined);
    setError("");
    const timer = window.setTimeout(async()=>{
      try {
        const res = await fetch(url+"&limit="+pageSize+"&offset="+offset,{signal:controller.signal});
        if(!res.ok) throw Error();
        const data = await res.json();
        if(!controller.signal.aborted) setResult(data);
      } catch {
        if(!controller.signal.aborted) setError("Could not load findings. Check your connection to Attesta.");
      }
    },200);
    return ()=>{clearTimeout(timer);controller.abort();};
  },[url,offset,revision]);
  function save() {
    try {
      localStorage.setItem("attesta.report.filters",JSON.stringify({...filters,search:""}));
      setNotice("Saved state, severity and scope on this device. Search text stays private.");
    } catch {setNotice("Browser storage unavailable.");}
  }
  function load() {
    try {
      const record = localStorage.getItem("attesta.report.filters");
      if(!record){setNotice("No saved filters on this device.");return;}
      change(JSON.parse(record));
    } catch {setNotice("Could not read saved filters.");}
  }
  return <section className="overview report-panel">
    <article>
      <div className="ov-line"><strong>Findings report</strong>
        <div><button onClick={save}>Save filters</button>{" "}<button onClick={load}>Load filters</button>{" "}
        <button onClick={()=>change(defaults)}>Reset</button></div>
      </div>
      <div className="report-filters">
        <label>Asset or rule<input type="search" placeholder="Search by name or rule ID" value={filters.search} onChange={e=>change({search:e.target.value})}/></label>
        <label>Verdict<select aria-label="Verdict" value={filters.state} onChange={e=>change({state:e.target.value})}><option value="">All verdicts</option>
          {states.map(s=><option key={s} value={s}>{label(s)}</option>)}</select></label>
        <label>Severity<select aria-label="Severity" value={filters.severity} onChange={e=>change({severity:e.target.value})}><option value="">All severities</option>
          {["critical","high","medium","low","unknown"].map(s=><option key={s}>{s}</option>)}</select></label>
        <label>Scope<select aria-label="Scope" value={String(filters.history)} onChange={e=>change({history:e.target.value==="true"})}>
          <option value="false">Latest per asset and rule</option><option value="true">All observations</option></select></label>
      </div>
      <div role="status">{notice}</div>
    </article>
    <article>
      <div className="ov-line">
        <strong aria-live="polite">{result ? result.total+" matching results" : error || "Loading…"}</strong>
        <button onClick={()=>reload(v=>v+1)}>Refresh results</button>
        {result && result.total>0 && result.total<=10000 && <div className="report-downloads">
          {["csv","json","html"].map(fmt=><a key={fmt} href={url+"&export="+fmt} download>Export {fmt.toUpperCase()}</a>)}
        </div>}
      </div>
      {result && result.total>10000 && <p>Narrow the filters to 10,000 rows or fewer to export.</p>}
      {result && !result.total && <p>Try a different filter or record an assessment to get started.</p>}
      {result && result.rows.length>0 && <div style={{overflowX:"auto"}}><table>
        <thead><tr>{["Asset","Rule","Verdict","Severity","Source","Observed"].map(s=><th key={s}>{s}</th>)}</tr></thead>
        <tbody>{result.rows.map((r,index)=><tr key={r.run_id+r.asset+index}>
          <td>{r.asset}</td><td>{r.rule_id}</td><td><strong style={{color:r.state==="exposed"?"var(--danger)":"inherit"}}>{label(r.state)}</strong></td>
          <td>{r.severity}</td><td>{r.source}</td><td>{new Date(r.observed_at).toLocaleString()}</td>
        </tr>)}</tbody>
      </table></div>}
      <div className="ov-line"><small>Unknown means further review is needed. Demo observations are synthetic.</small>
        <div><button disabled={!offset} onClick={()=>setOffset(offset-pageSize)}>Previous</button>{" "}
        <button disabled={!result||offset+pageSize>=result.total} onClick={()=>setOffset(offset+pageSize)}>Next</button></div>
      </div>
    </article>
  </section>;
}
