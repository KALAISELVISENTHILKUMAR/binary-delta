import {sealEvidence} from "./policy.mjs";
const $=id=>document.getElementById(id);
const left=$("before"),right=$("after"),status=$("status"),results=$("results"),out=$("export");
let job,serial=0,report=null;
const cap=32*1024*1024, policyInput=$("policy");
function state(message,tone="neutral"){status.textContent=message;status.dataset.tone=tone;}
function reset(){job?.terminate();job=null;serial++;report=null;out.disabled=true;results.hidden=true;}
function add(parent,tag,value,className){const el=document.createElement(tag);el.textContent=value;if(className)el.className=className;parent.append(el);return el;}
function evidence(cell,s){if(!s){cell.textContent="Not present";return;}add(cell,"span",s.size+" B · "+(["read","write","execute"].filter(f=>s.flags?.[f]).join(", ")||"no access flags"));add(cell,"small","Offset "+(s.offset===null?"not file-backed":"0x"+s.offset.toString(16))+" · Address "+s.address);add(cell,"code",s.sha256??"No file-backed digest");}
function show(data){
  report=data;
  $("summaries").replaceChildren();$("alerts").replaceChildren();$("changes").replaceChildren();
  for(const [label,b] of [["Baseline",data.before],["Candidate",data.after]]){
    const card=add($("summaries"),"article","","card");add(card,"b",label);add(card,"p",b.format+" · "+b.architecture+" · "+b.bits+"-bit · "+b.size+" B");add(card,"p","SHA-256");add(card,"code",b.sha256);
  }
  const verdict=$("policy-result");verdict.replaceChildren();verdict.dataset.decision=data.policy?.decision??"";
  if(data.policy){add(verdict,"b","Release policy: "+data.policy.decision);for(const reason of data.policy.reasons.slice(0,12))add(verdict,"p",reason);if(data.policy.reasons.length>12)add(verdict,"p","Download the receipt for all hold reasons.");if(data.policy.decision==="PASS")add(verdict,"p","This comparison meets the selected checks. It does not establish who built the files.");}
  for(const a of data.alerts??[])add($("alerts"),"p",(a.code?a.code+" · ":"")+a.message,"alert");
  $("section-query").value="";
  $("section-mode").value="changed";
  renderSections();
  const changes=data.compatible===false?[]:(data.changes??[]).filter(x=>x.kind!=="unchanged");
  state(data.compatible===false?"Incompatible build formats or architectures":changes.length?changes.length+" section changes found":data.before.sha256===data.after.sha256?"Files match byte for byte":"No section changes detected; file digests differ",data.compatible===false||changes.length||data.alerts?.length?"review":"ok");
  results.hidden=false;out.disabled=false;
}
function renderSections(){
  if(!report)return;
  const target=$("changes"),count=$("section-count"),filters=$("section-filters");
  target.replaceChildren();
  filters.hidden=report.compatible===false;
  if(report.compatible===false){count.textContent="";add(target,"p","Section comparison is unavailable for this pair.");return;}
  const all=report.changes??[],changed=all.filter(x=>x.kind!=="unchanged");
  const executable=x=>x.before?.flags?.execute||x.after?.flags?.execute;
  const mode=$("section-mode").value,q=$("section-query").value.trim().toLowerCase();
  const hits=(mode==="all"?all:mode==="exec"?changed.filter(executable):changed).filter(c=>[c.name,c.kind,...(c.fields??[])].join(" ").toLowerCase().includes(q));
  const limit=250;
  count.textContent="Showing "+Math.min(hits.length,limit)+" of "+hits.length+" matching · "+changed.length+" changed / "+all.length+" compared · "+changed.filter(executable).length+" executable changed";
  if(!hits.length){add(target,"p",changed.length===0&&mode==="changed"&&!q?"No section changes detected.":"No sections match these filters.");return;}
  const table=add(add(target,"div","","tablewrap"),"table",""),head=add(add(table,"thead",""),"tr","");
  for(const label of ["Section","Change","Baseline","Candidate"])add(head,"th",label).scope="col";
  const body=add(table,"tbody","");
  for(const c of hits.slice(0,limit)){const row=add(body,"tr","");add(row,"td",c.name+(c.occurrence>1?" #"+c.occurrence:""));const info=add(row,"td",c.kind);if(c.fields?.length)add(info,"small",c.fields.join(", "));evidence(add(row,"td",""),c.before);evidence(add(row,"td",""),c.after);}
  if(hits.length>limit)add(target,"p","Display is limited to 250 rows. Download JSON for all comparison evidence.");
}
async function run(){
  reset();const id=serial;state("Reading build files…");
  try{
    const a=left.files[0],b=right.files[0];if(!a||!b)throw Error("Choose a baseline and a candidate first.");
    if(!a.size||!b.size||a.size>cap||b.size>cap)throw Error("Each input must be a nonempty file no larger than 32 MiB.");
    const [before,after]=await Promise.all([a.arrayBuffer(),b.arrayBuffer()]);
    let policy;
    const selectedPolicy=policyInput.files[0];
    if(selectedPolicy){if(selectedPolicy.size>1024*1024)throw Error("Release policy JSON must be 1 MiB or smaller.");try{policy=JSON.parse(await selectedPolicy.text());}catch{throw Error("Release policy is not valid JSON.");}}
    if(id!==serial)return;
    state("Inspecting file headers and sections…");
    job=new Worker("./worker.mjs",{type:"module"});
    job.onmessage=e=>{
      if(e.data.id!==id||id!==serial)return;
      job.terminate();job=null;
      try{if(e.data.error)throw Error(e.data.error);show(e.data.result);}catch(err){reset();state(err.message,"error");}
    };
    job.onerror=()=>{if(id===serial){reset();state("The inspection worker could not load or stopped unexpectedly. Reload and try again.","error");}};
    job.postMessage({id,before,after,policy},[before,after]);
  }catch(err){if(id===serial){reset();state(err.message,"error");}}
}
$("compare").addEventListener("click",()=>run());
$("section-mode").addEventListener("change",renderSections);
$("section-query").addEventListener("input",renderSections);
for(const el of [left,right,policyInput])el.addEventListener("change",()=>{reset();state("Build selection changed. Choose Compare builds to inspect.");});
$("clear").addEventListener("click",()=>{reset();left.value="";right.value="";policyInput.value="";state("No builds compared yet.");});
out.addEventListener("click",async()=>{
  if(!report)return;
  const id=serial;out.disabled=true;
  try{
    const receipt=await sealEvidence(report);
    if(id!==serial)return;
    const a=document.createElement("a");
    const url=URL.createObjectURL(new Blob([JSON.stringify(receipt)+"\n"],{type:"application/json"}));
    a.href=url;a.download="binary-delta-evidence.json";a.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  }catch(error){if(id===serial)state("Could not export evidence: "+error.message,"error");}
  finally{if(id===serial)out.disabled=false;}
});
