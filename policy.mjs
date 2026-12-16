// Conservative release-review policy and SHA-256 integrity receipts.
// A receipt is a checksum, not a signature or a claim of provenance.
import {compare} from './binary.mjs';
const SHA=/^[a-f0-9]{64}$/;
const isSha=v=>typeof v==='string'&&SHA.test(v);
const MAX_ROWS=4096, MAX_JSON=8*1024*1024;
function plain(v){return !!v&&typeof v==='object'&&(Object.getPrototypeOf(v)===Object.prototype||Object.getPrototypeOf(v)===null);}
const own=(v,k)=>Object.prototype.hasOwnProperty.call(v,k);
function keysOnly(v,keys){return plain(v)&&Object.keys(v).every(k=>keys.includes(k));}
const key=(name,n)=>JSON.stringify([name,n]);
function parsePolicy(p){
 if(!keysOnly(p,['schema','baselineSha256','candidateSha256','allowedExecutableChanges','identical']))throw Error('Unknown or malformed policy fields.');
 if(own(p,'schema')&&p.schema!=='binarydelta-policy/v1')throw Error('Unsupported policy schema.');
 if(own(p,'identical')&&typeof p.identical!=='boolean')throw Error('identical must be boolean.');
 for(const k of ['baselineSha256','candidateSha256'])if(own(p,k)&&!isSha(p[k]))throw Error(k+' must be a lowercase SHA-256 digest.');
 const rows=own(p,'allowedExecutableChanges')?p.allowedExecutableChanges:[];
 if(!Array.isArray(rows)||rows.length>MAX_ROWS)throw Error('Invalid executable review list.');
 if(rows.length&&(!isSha(p.baselineSha256)||!isSha(p.candidateSha256)))throw Error('Executable approvals require exact baseline and candidate digest pins.');
 const allowed=new Map;
 for(const row of rows){
  if(!keysOnly(row,['name','occurrence','beforeSha256','afterSha256'])||typeof row.name!=='string'||row.name.length>1024||
   !Number.isInteger(row.occurrence)||row.occurrence<1||row.occurrence>MAX_ROWS||
   !isSha(row.beforeSha256)||!isSha(row.afterSha256)||row.beforeSha256===row.afterSha256)throw Error('Invalid executable approval.');
  const id=key(row.name,row.occurrence);
  if(allowed.has(id))throw Error('Duplicate executable approval.');
  allowed.set(id,row);
 }
 return {allowed};
}
function validReport(r){
 if(!plain(r)||!isSha(r.sha256)||!['ELF','PE','Mach-O'].includes(r.format)||typeof r.machine!=='string'||
  ![32,64].includes(r.bits)||!['little','big'].includes(r.endian)||typeof r.architecture!=='string'||
  (r.entry!==null&&typeof r.entry!=='string')||!Array.isArray(r.sections)||r.sections.length>MAX_ROWS||
  !Number.isSafeInteger(r.size)||r.size<4)return false;
 return r.sections.every(s=>plain(s)&&typeof s.name==='string'&&s.name.length<=1024&&
  typeof s.address==='string'&&typeof s.memorySize==='string'&&Number.isSafeInteger(s.size)&&s.size>=0&&
  (s.offset===null||Number.isSafeInteger(s.offset)&&s.offset>=0)&&plain(s.flags)&&
  ['read','write','execute'].every(k=>typeof s.flags[k]==='boolean')&&
  (s.size===0?s.sha256===null&&s.offset===null:isSha(s.sha256)&&s.offset!==null&&s.offset+s.size<=r.size));
}
function label(c){return JSON.stringify(c.name)+(c.occurrence>1?' #'+c.occurrence:'');}
export function evaluate(before,after,policy={}){
 const reasons=[],checks=[];
 function add(code,pass,message){
  checks.push({code,pass,message});if(!pass)reasons.push(message);
 }
 function result(){return {decision:reasons.length?'HOLD':'PASS',reasons,checks};}
 let allowed;
 try{({allowed}=parsePolicy(policy));}catch(error){add('INVALID_POLICY',false,error.message);return result();}
 if(!validReport(before)||!validReport(after)){
  add('INVALID_REPORT',false,'Both inputs must be valid BinaryDelta inspection reports.');return result();
 }
 const diff=compare(before,after), used=new Set;
 add('TARGET',diff.compatible,'Binary target must match the baseline.');
 add('SECTION_EVIDENCE',before.sections.length>0&&after.sections.length>0,'Both files must contain section evidence.');
 add('EXECUTABLE_EVIDENCE',[before,after].every(r=>r.sections.some(s=>s.flags.execute&&isSha(s.sha256))),
     'Both files must have at least one file-backed executable section.');
 add('ENTRY',before.entry===after.entry,'Declared entry point must match the baseline.');
 if(policy.identical)add('IDENTICAL',diff.identical,'Candidate must be byte-identical to the baseline.');
 const basePin=!policy.baselineSha256||before.sha256===policy.baselineSha256,
       candPin=!policy.candidateSha256||after.sha256===policy.candidateSha256;
 if(policy.baselineSha256)add('BASELINE_PIN',basePin,'Baseline must match its pinned SHA-256.');
 if(policy.candidateSha256)add('CANDIDATE_PIN',candPin,'Candidate must match its pinned SHA-256.');
 const rwx=after.sections.filter(s=>s.flags.execute&&s.flags.write);
 add('NO_WRITABLE_EXECUTABLE',!rwx.length,'Candidate declares writable AND executable section permissions.');
 let reviewed=0;
 for(const c of diff.changes){
  const a=c.before,b=c.after;
  if(!a?.flags.execute&&!b?.flags.execute)continue;
  if(c.kind==='unchanged')continue;
  const id=key(c.name,c.occurrence), approval=allowed.get(id);
  const bytesOnly=c.fields.length===1&&c.fields[0]==='sha256';
  if(a?.flags.execute&&b?.flags.execute&&bytesOnly&&approval&&basePin&&candPin&&
     approval.beforeSha256===a.sha256&&approval.afterSha256===b.sha256){used.add(id);reviewed++;continue;}
  add('UNREVIEWED_EXECUTABLE_CHANGE',false,'Executable evidence changed without an exact approval: '+label(c)+'.');
 }
 if(allowed.size)add('STALE_APPROVAL',allowed.size===used.size,'Policy includes an unused executable approval.');
 // Whole-file drift outside observed sections cannot be explained by this report.
 const unassigned=!diff.identical&&!diff.changes.some(c=>c.kind!=='unchanged');
 add('UNASSIGNED_FILE_DRIFT',!unassigned||(!!policy.baselineSha256&&!!policy.candidateSha256&&basePin&&candPin),
     'Whole-file bytes differ while all compared sections match; exact file pins are required.');
 if(reviewed)add('EXACT_APPROVALS_USED',true,reviewed+' executable change(s) matched exact approvals and file pins.');
 return result();
}

function canonical(input) {
 let visits=0, units=0;
 function charge(n){units+=n;if(units>MAX_JSON)throw Error('Receipt exceeds the canonical JSON size budget.');}
 function walk(v,depth){
  if(++visits>300000||depth>48)throw Error('Receipt exceeds the canonical JSON structural budget.');
  charge(1);
  if(v===null)return 'null';
  if(typeof v==='string'){ const quoted=JSON.stringify(v);charge(quoted.length);return quoted; }
  if(typeof v==='boolean'||typeof v==='number'&&Number.isFinite(v))return JSON.stringify(v);
  if(Array.isArray(v)){
   const children=[];for(let i=0;i<v.length;i++){if(!own(v,i))throw Error('Receipt contains a sparse array.');children.push(walk(v[i],depth+1));}
   return '['+children.join(',')+']';
  }
  if(!plain(v))throw Error('Receipt must contain only standard JSON values.');
  const children=[];
  for(const k of Object.keys(v).sort()){
   const quoted=JSON.stringify(k);charge(quoted.length);
   children.push(quoted+':'+walk(v[k],depth+1));
  }
  return '{'+children.join(',')+'}';
 }
 const json=walk(input,0),encoded=new TextEncoder().encode(json);
 if(encoded.length>MAX_JSON)throw Error('Receipt exceeds the canonical JSON size budget.');
 return {json,encoded};
}
async function hash(v){
 const buffer=await globalThis.crypto.subtle.digest('SHA-256',v);
 return Array.from(new Uint8Array(buffer),x=>x.toString(16).padStart(2,'0')).join('');
}
export async function sealEvidence(payload){
 const {json,encoded}=canonical(payload);
 return {schema:'binarydelta-evidence/v1',algorithm:'SHA-256',payload:JSON.parse(json),checksum:await hash(encoded)};
}
export async function verifyEvidence(receipt){
 try{
  if(!keysOnly(receipt,['schema','algorithm','payload','checksum'])||receipt.schema!=='binarydelta-evidence/v1'||
     receipt.algorithm!=='SHA-256'||!isSha(receipt.checksum)||!own(receipt,'payload'))return false;
  return receipt.checksum===await hash(canonical(receipt.payload).encoded);
 }catch{return false;}
}
