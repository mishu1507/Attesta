import { useEffect, useState } from "react";

type Cycle = {
  id:string; completed:string; checks:Record<string,string>; alerts:string[];
  quiet:boolean; notify:boolean; interval:number; recurring:boolean;
};
type Period = {cycles:number; attention:number; incomplete:number; notifications:number; latest:Cycle|null};
export type ProtectionReport = {day:Period; week:Period; worker?:{completed:string;overdue:boolean}|null};

export default function Protection({report,live,enableLive,silences}:{
  silences?:Record<string,number>;
  report:ProtectionReport|null; live:boolean; enableLive:()=>void
}) {
  const [period,choose] = useState<"day"|"week">("day");
  const [enabled,setEnabled] = useState(()=>localStorage.getItem("attesta_desktop")==="on");
  const [message,setMessage] = useState("");
  const [minutes,setMinutes] = useState(()=>{
    const saved=localStorage.getItem("attesta_alert_minutes");
    return saved && ["0","15","30","60"].includes(saved) ? Number(saved) : 30;
  });
  const latest = report?.week.latest;
  const summary = report?.[period];
  useEffect(()=>{
    if (!enabled || !live || !latest?.notify || !("Notification" in window) || Notification.permission!=="granted") return;
    const now=Date.now();
    const critical=latest.checks.malware==="review";
    if (!critical && latest.alerts.every(name=>Math.max(silences?.all??0,silences?.[name]??0)*1000>now)) return;
    if (now-Date.parse(latest.completed)>120000 || localStorage.getItem("attesta_alert")===latest.id) return;
    try {
      const elapsed=now-Number(localStorage.getItem("attesta_last_popup"));
      const lastCritical=Number(localStorage.getItem("attesta_last_critical"));
      if (elapsed>=0 && elapsed<minutes*60000 && (!critical || now-lastCritical<minutes*60000)) {
        localStorage.setItem("attesta_alert",latest.id);
        return;
      }
      new Notification(critical?"Attesta · Malware review":"Attesta · Review needed",{body:"Review the latest checks in the dashboard.",tag:"attesta-local"});
      if (critical) localStorage.setItem("attesta_last_critical",String(now));
      localStorage.setItem("attesta_alert",latest.id);
      localStorage.setItem("attesta_last_popup",String(now));
    } catch {setMessage("Desktop alerts unavailable. Check this dashboard for updates.");}
  },[enabled,live,latest,minutes,silences]);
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
    {enabled && <div>
      <label>Desktop alerts{" "}
        <select value={minutes} onChange={event=>{
          localStorage.setItem("attesta_alert_minutes",event.target.value);
          setMinutes(Number(event.target.value));
        }}>
          <option value="30">At most once every 30 minutes</option>
          <option value="60">At most once an hour</option>
          <option value="15">At most once every 15 minutes</option>
          <option value="0">Every new alert</option>
        </select>
      </label>
      {minutes>0 && <p>Malware reviews can interrupt a routine cooldown once per interval. Other updates stay here.</p>}
    </div>}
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
