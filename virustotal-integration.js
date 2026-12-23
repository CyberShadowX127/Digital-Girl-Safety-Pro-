// Standalone VirusTotal UI integration. Load with type="module" after existing page scripts.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
const SUPABASE_URL="https://kizxzeldgjebjdwspjkc.supabase.co";
const SUPABASE_PUBLISHABLE_KEY="sb_publishable_9PlNURKVjL_XOo0VxXK9tA_kZTK48Wm'; 

async function installVirusTotal(){
  if(SUPABASE_PUBLISHABLE_KEY.includes("PASTE_")){
    console.error("Add the new Supabase Publishable key in virustotal-integration.js"); return;
  }
  const client=createClient(SUPABASE_URL,SUPABASE_PUBLISHABLE_KEY,{auth:{persistSession:true,autoRefreshToken:true}});
  const {data,error}=await client.auth.getSession(); if(error) throw error;
  if(!data.session){const login=await client.auth.signInAnonymously();if(login.error)throw login.error;}

  const original=window.analyzeUrl;
  if(typeof original!=="function"){console.error("window.analyzeUrl not found; check script order.");return;}
  if(window.__gdsVirusTotalReady)return;
  window.__gdsVirusTotalReady=true;

  window.analyzeUrl=async function(...args){
    const local=original.apply(this,args); // preserve existing local heuristic
    const raw=document.getElementById("urlInput")?.value?.trim();
    const output=document.getElementById("urlResult");
    if(!raw||!output)return local;
    let box=document.getElementById("gdsVirusTotalResult");
    if(!box){box=document.createElement("section");box.id="gdsVirusTotalResult";box.style.marginTop="14px";output.appendChild(box);}
    box.className="notice warn";box.textContent="جارٍ فحص الرابط عبر VirusTotal…";
    try{
      const {data,error}=await client.functions.invoke("link-check",{body:{url:raw}});
      if(error)throw error;if(!data||data.error)throw new Error(data?.error||"لم تصل نتيجة الفحص");
      const s=data.stats||{};
      box.replaceChildren();
      const h=document.createElement("h3");h.textContent="نتيجة VirusTotal";box.appendChild(h);
      const v=document.createElement("p");
      v.textContent=data.status!=="completed"?"التحليل ما زال قيد التنفيذ، ولا توجد نتيجة نهائية بعد.":
        data.verdict==="malicious"?"الخطورة: ضار — توجد اكتشافات ضارة.":
        data.verdict==="suspicious"?"الخطورة: مشبوه — توجد محركات صنفته كمشبوه.":
        "لم تسجل النتائج الحالية اكتشافات ضارة أو مشبوهة.";
      box.appendChild(v);
      const ul=document.createElement("ul");
      for(const [label,value] of [["ضار Malicious",s.malicious],["مشبوه Suspicious",s.suspicious],
        ["لم يكتشف تهديدًا Harmless",s.harmless],["لم يصدر حكم Undetected",s.undetected],
        ["انتهت المهلة Timeout",s.timeout],["الإجمالي",s.total]]){
        const li=document.createElement("li");li.textContent=label+": "+Number(value||0);ul.appendChild(li);
      }
      box.appendChild(ul);
      const note=document.createElement("p");note.textContent="عدم اكتشاف تهديد لا يضمن أن الرابط آمن.";box.appendChild(note);
      if(data.checked_at){const t=document.createElement("p");t.textContent="وقت الفحص: "+new Date(data.checked_at).toLocaleString("ar-EG");box.appendChild(t);}
      if(data.permalink){const a=document.createElement("a");a.href=data.permalink;a.target="_blank";a.rel="noopener noreferrer";a.textContent="فتح تقرير VirusTotal";box.appendChild(a);}
      box.className=data.verdict==="malicious"?"notice danger":
        (data.verdict==="suspicious"||data.status!=="completed")?"notice warn":"notice good";
    }catch(e){box.className="notice warn";box.textContent="تعذر فحص VirusTotal: "+(e?.message||e);}
    return local;
  };
}
installVirusTotal().catch(e=>console.error("VirusTotal initialization failed:",e));
