// Supabase Edge Function: VirusTotal URL scan
// Required Secret: VIRUSTOTAL_API_KEY
const corsHeaders = {
  "Access-Control-Allow-Origin": "https://cybershadowx127.github.io",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (data: unknown, status=200) => new Response(JSON.stringify(data), {
  status, headers: {...corsHeaders, "Content-Type":"application/json"}
});
function urlId(value:string) {
  const bytes=new TextEncoder().encode(value); let binary="";
  for (const b of bytes) binary+=String.fromCharCode(b);
  return btoa(binary).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");
}
Deno.serve(async (req:Request) => {
  if(req.method==="OPTIONS") return new Response("ok",{headers:corsHeaders});
  if(req.method!=="POST") return json({error:"Method not allowed"},405);
  try {
    const key=Deno.env.get("VIRUSTOTAL_API_KEY");
    if(!key) return json({error:"VIRUSTOTAL_API_KEY is not configured"},500);
    const body=await req.json().catch(()=>({}));
    let raw=typeof body?.url==="string"?body.url.trim():"";
    if(!raw||raw.length>2048) return json({error:"Invalid URL"},400);
    if(!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw="https://"+raw;
    let parsed:URL;
    try { parsed=new URL(raw); } catch { return json({error:"Invalid URL format"},400); }
    if(!["http:","https:"].includes(parsed.protocol)||parsed.username||parsed.password)
      return json({error:"Only credential-free HTTP/HTTPS URLs are allowed"},400);

    const submit=await fetch("https://www.virustotal.com/api/v3/urls",{
      method:"POST",headers:{"x-apikey":key,"content-type":"application/x-www-form-urlencoded"},
      body:new URLSearchParams({url:parsed.href})
    });
    const submitted=await submit.json().catch(()=>({}));
    if(!submit.ok) return json({error:submit.status===429?"VirusTotal rate limit reached":(submitted?.error?.message||"VirusTotal submission failed"),status:submit.status},submit.status===429?429:502);
    const id=submitted?.data?.id;
    if(!id) return json({error:"Missing analysis ID"},502);

    let attrs:any={};
    for(let i=0;i<8;i++){
      const response=await fetch("https://www.virustotal.com/api/v3/analyses/"+encodeURIComponent(id),{headers:{"x-apikey":key}});
      const report=await response.json().catch(()=>({}));
      if(!response.ok) return json({error:report?.error?.message||"Could not retrieve analysis"},502);
      attrs=report?.data?.attributes||{};
      if(attrs.status==="completed") break;
      if(i<7) await new Promise(r=>setTimeout(r,1500));
    }
    const s=attrs.stats||{}, malicious=Number(s.malicious||0), suspicious=Number(s.suspicious||0),
      harmless=Number(s.harmless||0), undetected=Number(s.undetected||0), timeout=Number(s.timeout||0);
    const completed=attrs.status==="completed";
    return json({
      success:true,source:"VirusTotal",status:completed?"completed":(attrs.status||"queued"),
      verdict:!completed?"pending":malicious>0?"malicious":suspicious>0?"suspicious":"no_detection",
      stats:{malicious,suspicious,harmless,undetected,timeout,total:malicious+suspicious+harmless+undetected+timeout},
      analysis_id:id,checked_at:new Date().toISOString(),
      permalink:"https://www.virustotal.com/gui/url/"+urlId(parsed.href),
      message:completed?"Analysis completed":"Analysis still processing; check the report again shortly"
    });
  } catch(e) {
    console.error("VirusTotal scan error",e);
    return json({error:"Internal scanning service error"},500);
  }
});
