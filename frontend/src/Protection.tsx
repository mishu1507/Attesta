import { useEffect, useState } from "react";

type Cycle = {
  id:string; completed:string; checks:Record<string,string>; alerts:string[];
  quiet:boolean; notify:boolean; interval:number; recurring:boolean;
};
type Period = {cycles:number; attention:number; incomplete:number; notifications:number; latest:Cycle|null};
export type ProtectionReport = {day:Period; week:Period; worker?:{completed:string;overdue:boolean}|null};

export default function Protection({report,live,enableLive}:{
  report:ProtectionReport|null; live:boolean; enableLive:()=>void
}) {
  const [period,choose] = useState<"day"|"week">("day");
  const [enabled,setEnabled] = useState(()=>localStorage.getItem("attesta_desktop")==="on");
  const [message,setMessage] = useState("");
  const latest = report?.week.latest;
  const summary = report?.[period];
  useEffect(()=>{
    if (!enabled || !live || !latest?.notify || !("Notification" in window) || Notification.permission!=="granted") return;
    if (Date.now()-Date.parse(latest.completed)>120000 || localStorage.getItem("attesta_alert")===latest.id) return;
    try {
      new Notification("Attesta · Review needed",{body:latest.alerts.length+" local checks need attention. Open the dashboard for details.",tag:"attesta-local"});
      localStorage.setItem("attesta_alert",latest.id);
    } catch {setMessage("Desktop alerts unavailable. Check this dashboard for updates.");}
  },[enabled,live,latest]);
  async function toggle(){
    setMessage("");
    if(!enabled){
      try {
        if(!("Notification" in window) || await Notification.requestPermission()!=="granted"){
          setMessage("Desktop notifications need browser permission on localhost or HTTPS.");
          return;
        }
      } catch {
        setMessage("This browser cannot enable desktop notifications.");
        return;
      }
      enableLive();
    }
    localStorage.setItem("attesta_desktop",enabled?"off":"on");
    setEnabled(!enabled);
  }
  return <article>
    <div className="ov-line"><strong>Continuous protection</strong>
      <button onClick={toggle} aria-pressed={enabled}>{enabled?"Disable":"Enable"} desktop alerts</button>
    </div>
    {message && <p role="status">{message}</p>}
    {report?.worker?.overdue && <p role="alert"><b>Recurring check overdue</b> · Last scheduled result {new Date(report.worker.completed).toLocaleString()}. Check the worker service.</p>}
    {enabled && <p>{live?"Notifications use this visible dashboard’s refresh cycle.":"Alerts paused. Turn on refresh to resume."}</p>}
    {latest && summary ? <>
      <p><b>{latest.recurring?"Last scheduled cycle":"One-time check"}</b> · {new Date(latest.completed).toLocaleString()}
        {latest.quiet && " · Quiet window at last check"}</p>
      <div className="ov-key">{Object.entries(latest.checks).map(([name,value])=>
        <span key={name}><i style={{background:value==="ok"?"var(--ok)":"var(--warn)"}}/>{name} <b>{value}</b></span>)}</div>
      <div className="ov-line" style={{marginTop:16}}>
        <div>{(["day","week"] as const).map(key=><button key={key} aria-pressed={period===key}
          style={{borderColor:period===key?"var(--accent)":undefined,marginRight:6}} onClick={()=>choose(key)}>
          {key==="day"?"24 hours":"7 days"}</button>)}</div>
        <small aria-live="polite">{summary.cycles} {summary.cycles===1?"cycle":"cycles"} · {summary.attention} with alerts · {summary.incomplete} incomplete · {summary.notifications} new {summary.notifications===1?"alert":"alerts"}</small>
      </div>
    </> : <p>No cycles in the past seven days. Start <code>attesta protect run PATH</code> on the host using this database.</p>}
    <small>Cycles continue independently of this page. Desktop alerts require a visible tab and refresh. Check service status locally.</small>
  </article>;
}
