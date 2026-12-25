type Digest = {
  checked:number|null; stale:boolean; samples:number; recovered:number;
  silences:Record<string,number>; recurring:Record<string,number>;
  issues:{name:string; detail:string; severity:string; action:string}[];
  trends:{name:string; first:number; latest:number; delta:number}[];
};

export type {Digest};

export default function HealthDigest({data}:{data:Digest}) {
  const muted=Object.entries(data.silences);
  const repeats=Object.entries(data.recurring);
  return <article>
    <div className="ov-line">
      <strong>Daily health</strong>
      <small>{data.checked ? "Last check "+new Date(data.checked*1000).toLocaleString() : "No samples yet"}</small>
    </div>
    {muted.map(([name,until])=><p key={name}>
      Routine alerts paused for <b>{name}</b> until {new Date(until*1000).toLocaleString()}.
    </p>)}
    {!data.checked ? <p>Run <code>attesta health --watch 300</code> on this host to track resource use and recurring issues.</p> :
    <>
      {data.stale && <p><b>Watcher overdue.</b> These results may be out of date. Check the monitoring process.</p>}
      <p>{data.issues.length} open at last check · {data.recovered} resolved · {data.samples} samples in the last 24 hourly buckets</p>
      {data.issues.map(issue=><div key={issue.name} className="ov-result">
        <b style={{color:issue.severity==="critical"?"var(--danger)":"var(--warn)"}}>{issue.severity}</b>
        <span><b>{issue.name}</b> · {issue.detail}</span>
        <span>{issue.action}</span>
      </div>)}
      {repeats.length>0 && <p>Investigate repeat incidents · {repeats.map(([name,n])=>name+" opened "+n+" times").join(", ")}</p>}
      {data.trends.length>0 && <details>
        <summary>Resource trends</summary>
        {data.trends.map(t=><p key={t.name}>
          {t.name} {t.name==="memory"?"available":"used"} · {t.first}% → {t.latest}% ({t.delta>0?"+":""}{t.delta} percentage points)
        </p>)}
      </details>}
    </>}
  </article>;
}
