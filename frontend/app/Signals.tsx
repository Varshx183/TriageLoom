import { Bell, ChevronRight, Crosshair } from "lucide-react";
import { useEffect, useRef, useState } from "react";

export type Technique = {id:string,name:string,tactics:string[]};
type Notice = {id:string,case:string,at:string,title:string,label:string,severity:string,asset:string};
export type Signals = {
  stats:Record<string,number>,
  techniques:(Technique & {count:number,target:string})[],
  notices:Notice[],
  feed:{active:boolean,failed:boolean,updated?:string,ranges:number}
};

export function Inbox({items,open}:{items:Notice[],open:(key:string)=>void}){
  const [expanded,setExpanded]=useState(false);
  const [enabled,setEnabled]=useState(false);
  const [message,setMessage]=useState("");
  const [read,setRead]=useState<string[]>([]);
  const last=useRef<Set<string>|null>(null);
  const unseen=items.filter(n=>!read.includes(n.id));
  useEffect(()=>{
    try {
      for(const suffix of ["read","desktop"]){
        const legacy=localStorage.getItem("siq."+suffix);
        if(legacy!==null && localStorage.getItem("tl."+suffix)===null) localStorage.setItem("tl."+suffix,legacy);
        if(legacy!==null) localStorage.removeItem("siq."+suffix);
      }
      const stored=JSON.parse(localStorage.getItem("tl.read")||"[]");
      if(Array.isArray(stored))setRead(stored);
      setEnabled("Notification" in window && Notification.permission==="granted" && localStorage.getItem("tl.desktop")==="on");
    }catch{}
  },[]);
  useEffect(()=>{
    const prev=last.current;
    last.current=new Set(items.map(n=>n.id));
    if(!prev||!enabled)return;
    const fresh=items.filter(n=>!prev.has(n.id));
    if(!fresh.length)return;
    try{
      const alert=new Notification("TriageLoom",{
        body:fresh.length>1?fresh.length+" investigation updates":fresh[0].severity+" · "+fresh[0].title,
        tag:"tl-case"
      });
      alert.onclick=()=>{window.focus();setExpanded(true);alert.close()};
    }catch{setMessage("Desktop delivery unavailable. Use the inbox.");}
  },[items,enabled]);
  async function toggle(){
    try{
      if(!enabled && (!("Notification" in window)||await Notification.requestPermission()!=="granted")){
        setMessage("Allow browser notifications in site settings to enable desktop alerts.");
        return;
      }
      localStorage.setItem("tl.desktop",enabled?"off":"on");
      setEnabled(!enabled);
      setMessage("");
    }catch{setMessage("Desktop alerts unavailable in this browser.");}
  }
  function mark(ids:string[]){
    const next=items.filter(n=>ids.includes(n.id)||read.includes(n.id)).map(n=>n.id);
    setRead(next);
    try{localStorage.setItem("tl.read",JSON.stringify(next))}catch{}
  }
  return <div className="tl-bell">
    <button aria-label="Notifications" aria-expanded={expanded} onClick={()=>setExpanded(!expanded)}><Bell/>{unseen.length>0&&<b>{unseen.length}</b>}</button>
    {expanded&&<section className="tl-inbox card" onKeyDown={e=>{if(e.key==="Escape")setExpanded(false)}}>
      <div className="bar"><h2>Notifications</h2><button className="text" onClick={()=>mark(items.map(n=>n.id))}>Mark all read</button></div>
      <button className="text" onClick={toggle}>{enabled?"Disable desktop alerts":"Enable desktop alerts"}</button>
      <p>{message||"Latest 50 live updates · Desktop alerts require an open workspace."}</p>
      {!items.length&&<p>No investigation updates yet.</p>}
      {items.map(n=><button key={n.id} className="tl-note" onClick={()=>{mark([n.id]);setExpanded(false);open(n.case)}}>
        <strong>{!read.includes(n.id)?"● ":""}{n.title} · {n.severity}</strong>
        <span>{n.label}</span>
        <small>{n.asset} · {new Date(n.at).toLocaleString()}</small>
      </button>)}
    </section>}
  </div>
}

export function SignalPanel({data,days,open}:{data:Signals,days:string,open:(id:string)=>void}){
  const {stats:s,techniques,feed}=data;
  return <article className="card tl-signals">
    <div className="bar"><h2><Crosshair size={17}/> MITRE ATT&CK</h2>
      <span>{s.tagged||0} of {s.total||0} alerts tagged · {days} days</span></div>
    <div className="tl-grid">
      <div>
        {!techniques.length&&<p>No Wazuh technique IDs in this period.</p>}
        {techniques.map(t=><button key={t.id} onClick={()=>open(t.target)} className="tl-tech">
          <b>{t.id}</b><span>{t.name}<small>{t.tactics.join(" · ").replaceAll("-"," ")}</small></span>
          <strong>{t.count}</strong><ChevronRight size={15}/>
        </button>)}
        <p>Top 30 techniques in the latest 5,000 live alerts. Select a row for evidence.</p>
      </div>
      <div className="tl-feed">
        <h3>Spamhaus DROP · {feed.active?(feed.failed?"Cached":"Active"):"Unavailable"}</h3>
        <p>{feed.ranges.toLocaleString()} network ranges · {feed.updated?new Date(feed.updated).toLocaleString():"Waiting for sync"}</p>
        <strong>{s["DROP match"]||0} matches</strong> · {s["No DROP match"]||0} checked without a match
        <p>{s["No public IP"]||0} without public IPs · {(s["Not checked"]||0)+(s["Feed unavailable"]||0)} unchecked</p>
      </div>
    </div>
  </article>
}
