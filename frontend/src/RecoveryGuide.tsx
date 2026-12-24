import { useState } from "react";

export type RecoveryEvent = {
  sequence:number; time:string; id:string; event:string; verified:boolean|null; source?:string;
};

export default function RecoveryGuide({events}:{events:RecoveryEvent[]}) {
  const [selected,select] = useState("");
  const [step,move] = useState(0);
  const valid = (id:string)=>/^[a-f0-9]{32}$/.test(id);
  const snapshots = events.filter(row=>row.event==="snapshot" && valid(row.id) &&
    !events.some(e=>e.id===row.id && e.event==="expired"));
  const snapshot = snapshots.find(row=>row.id===selected);
  const drill = events.find(e=>e.id===selected && e.event==="drill" && e.verified);
  const plan = events.find(e=>e.source===selected && e.event==="batch_plan" && valid(e.id) && drill && e.sequence>drill.sequence);
  const applied = plan && events.some(e=>e.id===plan.id && e.event==="batch_apply_verified" && e.verified);
  const attempted = plan && events.some(e=>e.id===plan.id && e.sequence>plan.sequence);
  const steps = ["Verify evidence","Rehearse restore","Preview changes","Review and confirm"];
  return <details className="recovery-guide">
    <summary>Guided recovery</summary>
    <p>Use a trusted local terminal with the same database, keys and vault. This guide never executes commands. Refresh history after each terminal step.</p>
    {!snapshots.length ? <p>No recent snapshot available. Use <code>attesta recovery history</code> to inspect older records or create a snapshot from a trusted approved baseline.</p> :
      <div className="post-filters"><select aria-label="Recovery snapshot" value={selected} onChange={e=>{select(e.target.value);move(0);}}>
        <option value="">Select a recent snapshot</option>
        {snapshots.map(row=><option key={row.id} value={row.id}>{new Date(row.time).toLocaleString()} · {row.id.slice(0,12)}</option>)}
      </select></div>}
    {snapshot && <>
      <h4>Step {step+1} of 4 · {steps[step]}</h4>
      <code>{selected}</code>
      {step===0 && <p>Confirm the snapshot and original signing identity. Run <code>attesta doctor</code>. Stop if verification fails.</p>}
      {step===1 && <p>Verify a temporary recovery copy with <code>attesta recovery drill {selected}</code>. {drill?"Verified drill recorded.":"Waiting for a verified drill."}</p>}
      {step===2 && <p>Review tracked file differences with <code>attesta recovery plan-tree {selected}</code>. If unchanged, no restore is required. {plan?"Plan found.":"Waiting for a new plan."}</p>}
      {step===3 && plan && <>{applied ? <p>Application verified. Review the current files and service health. Inspect recovery history before considering rollback.</p> :
        attempted ? <p>Action already attempted. Inspect local recovery history before proceeding.</p> :
        <p>Confirm the plan ID, file list, backups and maintenance window. If approved, run <code>attesta recovery apply-group {plan.id}</code> and review the local confirmation prompt.</p>}</>}
      {step===3 && !plan && <p>Plan unavailable. Refresh history and review the snapshot again.</p>}
      <button disabled={step===0} onClick={()=>move(step-1)}>Back</button>{" "}
      {step<3 && <button disabled={(step===1 && !drill)||(step===2 && !plan)} onClick={()=>move(step+1)}>{step===0?"I verified the evidence":"Next step"}</button>}
    </>}
  </details>;
}
