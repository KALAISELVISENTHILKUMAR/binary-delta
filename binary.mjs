// Static executable metadata inspection. Inputs are never executed.
export const MAX_BYTES=32*1024*1024;
const LIMIT=4096, decoder=new TextDecoder;
const archELF={3:'x86',8:'MIPS',20:'PowerPC',21:'PowerPC64',40:'ARM',62:'x86-64',183:'AArch64',243:'RISC-V'};
const archPE={332:'x86',448:'ARM',452:'ARM',34404:'x86-64',43620:'AArch64'};
const archMach={7:'x86',16777223:'x86-64',12:'ARM',16777228:'AArch64',18:'PowerPC',16777234:'PowerPC64'};
const hex=n=>'0x'+n.toString(16);
const fail=message=>{throw new Error(message);};
const flags=(read,write,execute)=>({read:!!read,write:!!write,execute:!!execute});
function parser(bytes) {
 const dv=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
 let le=true;
 function bounds(p,s,label='Data'){
  if(!Number.isSafeInteger(p)||!Number.isSafeInteger(s)||p<0||s<0||p>bytes.length||s>bytes.length-p)fail(label+' exceeds file bounds.');
 }
 function small(value,label='File range'){if(value>BigInt(Number.MAX_SAFE_INTEGER))fail(label+' exceeds numeric bounds.');return Number(value);}
 const u=(p,n)=>{bounds(p,n);return n===1?dv.getUint8(p):n===2?dv.getUint16(p,le):n===4?dv.getUint32(p,le):dv.getBigUint64(p,le);};
 const num=(p,w)=>w===8?small(u(p,w)):u(p,w);
 function name(p,length,requireNull=false){
  bounds(p,length,'Section name');
  const end=Math.min(p+length,p+1024);let q=p;
  for(;q<end&&bytes[q]!==0;q++){}
  if(requireNull&&q===end)fail('Invalid or oversized ELF section name.');
  return decoder.decode(bytes.subarray(p,q));
 }
 function row(name,offset,size,memorySize,address,access,backed=true){
  if(backed&&size)bounds(offset,size,'Section data');
  return {name,offset:backed&&size?offset:null,size:backed?size:0,memorySize:String(memorySize),address:hex(address),flags:access};
 }
 function table(p,count,stride,label){
  if(!p||!count||count>LIMIT)fail('Invalid '+label+' table.');
  bounds(p,count*stride,label+' table');
 }
 function info(format,id,map,bits,sections,entry,addressMode){
  return {format,machine:hex(id),architecture:map[id]??'Unknown ('+hex(id)+')',bits,endian:le?'little':'big',entry,addressMode,sections};
 }
 const first=u(0,4);
 if(first===0x464c457f){
  const cls=u(4,1), enc=u(5,1);
  if(![1,2].includes(cls)||![1,2].includes(enc)||u(6,1)!==1)fail('Invalid ELF identification.');
  le=enc===1;
  const wide=cls===2,w=wide?8:4,header=wide?64:52;
  bounds(0,header,'ELF header');
  if(u(20,4)!==1||u(wide?52:40,2)<header)fail('Invalid ELF header.');
  const shoff=num(wide?40:32,w), ent=u(wide?58:46,2), sections=[];
  let count=u(wide?60:48,2), names=u(wide?62:50,2);
  if(shoff){
   if(ent<(wide?64:40)||shoff<header)fail('Invalid ELF section entry size or offset.');
   bounds(shoff,ent,'ELF section zero');
   if(!count)count=num(shoff+(wide?32:20),w);
   if(names===65535)names=u(shoff+(wide?40:24),4);
   table(shoff,count,ent,'ELF section');
   if(names>=count)fail('Invalid ELF section-name index.');
   let sp=0,ss=0;
   if(names){
    const q=shoff+names*ent;
    if(u(q+4,4)!==3)fail('ELF section-name table is not a string table.');
    sp=num(q+(wide?24:16),w);ss=num(q+(wide?32:20),w);bounds(sp,ss,'ELF section-name table');
   }
   for(let i=1;i<count;i++){
    const q=shoff+i*ent,ni=u(q,4),type=u(q+4,4),f=BigInt(u(q+8,w)),sz=u(q+(wide?32:20),w);
    if(!type)continue;
    if(names&&ni>=ss)fail('Invalid ELF section name index.');
    const label=names?name(sp+ni,ss-ni,true):'#'+i;
    sections.push(row(label,type===8?0:num(q+(wide?24:16),w),type===8?0:small(BigInt(sz)),sz,u(q+(wide?16:12),w),flags(f&2n,f&1n,f&4n),type!==8));
   }
  }else if(count||names)fail('ELF declares a missing section table.');
  return info('ELF',u(18,2),archELF,w*8,sections,hex(u(24,w)),'virtual address');
 }
 if((first&65535)===0x5a4d){
  const p=u(0x3c,4);bounds(p,24,'PE header');
  if(p<64||u(p,4)!==0x4550)fail('Invalid PE signature.');
  const count=u(p+6,2),opt=u(p+20,2),q=p+24;
  bounds(q,opt,'PE optional header');
  if(opt<2)fail('PE optional header is missing.');
  const magic=u(q,2);
  if(magic!==0x10b&&magic!==0x20b)fail('Unsupported PE optional header.');
  if(opt<(magic===0x10b?96:112))fail('Truncated PE optional header.');
  const sp=q+opt, sections=[];
  table(sp,count,40,'PE section');
  for(let i=0;i<count;i++){
   const j=sp+i*40,f=u(j+36,4);
   sections.push(row(name(j,8),u(j+20,4),u(j+16,4),u(j+8,4),u(j+12,4),flags(f&0x40000000,f&0x80000000,f&0x20000000)));
  }
  return info('PE',u(p+4,2),archPE,magic===0x20b?64:32,sections,hex(u(q+16,4)),'relative virtual address');
 }
 if([0xbebafeca,0xbfbafeca,0xcafebabe,0xcafebabf].includes(first))fail('Universal Mach-O is not supported; compare separate architecture slices.');
 if([0xfeedface,0xfeedfacf,0xcefaedfe,0xcffaedfe].includes(first)){
  le=first===0xfeedface||first===0xfeedfacf;
  const wide=first===0xfeedfacf||first===0xcffaedfe,h=wide?32:28,w=wide?8:4;
  bounds(0,h,'Mach-O header');
  const count=u(16,4),cmdSize=u(20,4),stop=h+cmdSize;
  if(count>LIMIT)fail('Too many Mach-O load commands.');
  bounds(h,cmdSize,'Mach-O load commands');
  const sections=[];let p=h,entry=null;
  for(let i=0;i<count;i++){
   if(p+8>stop)fail('Truncated Mach-O load command.');
   const c=u(p,4),s=u(p+4,4);
   if(s<8||s%w||s>stop-p)fail('Invalid Mach-O load command size.');
   if(c===0x80000028){if(s<24)fail('Truncated Mach-O entry command.');entry=hex(u(p+8,8));}
   if(c===1||c===0x19){
    if((c===0x19)!==wide)fail('Mach-O segment width does not match header.');
    const header=wide?72:56,stride=wide?80:68;
    if(s<header)fail('Truncated Mach-O segment.');
    const initial=u(p+(wide?60:44),4),n=u(p+(wide?64:48),4);
    if(n>LIMIT-sections.length||n*stride>s-header)fail('Invalid Mach-O section count.');
    for(let j=0;j<n;j++){
     const q=p+header+j*stride,sz=u(q+32+w,w),f=u(q+(wide?64:56),4),backing=![1,12,18].includes(f&255);
     sections.push(row(name(q+16,16)+':'+name(q,16),backing?u(q+(wide?48:40),4):0,backing?small(BigInt(sz)):0,sz,u(q+32,w),flags(initial&1,initial&2,initial&4),backing));
    }
   }
   p+=s;
  }
  if(p!==stop)fail('Mach-O command count does not match declared size.');
  return info('Mach-O',u(4,4),archMach,w*8,sections,entry,'virtual address; entry is LC_MAIN file-relative');
 }
 fail('Not a supported ELF, PE, or thin Mach-O binary.');
}
async function digest(bytes){
 const result=await globalThis.crypto.subtle.digest('SHA-256',bytes);
 return Array.from(new Uint8Array(result),x=>x.toString(16).padStart(2,'0')).join('');
}
export async function inspect(input){
 const view=input instanceof Uint8Array?input:input instanceof ArrayBuffer?new Uint8Array(input):fail('Expected bytes.');
 if(view.length<4||view.length>MAX_BYTES)fail('File must be 4 bytes to 32 MiB.');
 const bytes=new Uint8Array(view),report=parser(bytes);
 // Bound the work of overlapping ranges; aliases share the hash.
 const hashes=new Map;let work=0;
 for(const section of report.sections){
  if(section.offset===null)continue;
  const key=section.offset+':'+section.size;
  if(!hashes.has(key)){
   work+=section.size;if(work>MAX_BYTES*2)fail('Overlapping sections exceed the analysis budget.');
   hashes.set(key,null);
  }
 }
 for(const section of report.sections){
  if(section.offset===null){section.sha256=null;continue;}
  const key=section.offset+':'+section.size;
  if(!hashes.get(key))hashes.set(key,await digest(bytes.subarray(section.offset,section.offset+section.size)));
  section.sha256=hashes.get(key);
 }
 return {...report,size:bytes.length,sha256:await digest(bytes)};
}
function sectionIndex(sections){
 const counts=new Map,index=new Map;
 for(const s of sections){
  const occurrence=(counts.get(s.name)??0)+1;counts.set(s.name,occurrence);
  index.set(JSON.stringify([s.name,occurrence]),{section:s,occurrence});
 }
 return index;
}
export function compare(before,after){
 const compatible=['format','machine','architecture','bits','endian'].every(k=>before[k]===after[k]);
 const changes=[],alerts=[];
 const alert=(code,message)=>alerts.push({code,message});
 if(!compatible)alert('TARGET_CHANGED','Binary target changed; section names alone do not establish equivalence.');
 if(before.entry!==after.entry)alert('ENTRY_CHANGED','Declared entry point changed.');
 const left=sectionIndex(before.sections),right=sectionIndex(after.sections);
 for(const key of new Set([...left.keys(),...right.keys()])){
  const a=left.get(key)?.section??null,b=right.get(key)?.section??null;
  const name=(a??b).name,occurrence=(right.get(key)??left.get(key)).occurrence,label=JSON.stringify(name)+(occurrence>1?' #'+occurrence:'');
  const fields=!a||!b?[]:['sha256','size','memorySize','address','offset','flags'].filter(k=>k==='flags'?['read','write','execute'].some(f=>a.flags[f]!==b.flags[f]):a[k]!==b[k]);
  const kind=!a?'added':!b?'removed':fields.length?'changed':'unchanged',reasons=[];
  if(b?.flags.execute&&!a?.flags.execute){reasons.push('Execute flag added');alert('EXECUTE_ADDED',label+' now has executable permissions.');}
  if(b?.flags.execute&&b.flags.write&&!(a?.flags.execute&&a?.flags.write)){reasons.push('Writable + executable');alert('WRITABLE_EXECUTABLE_ADDED',label+' is now marked both writable and executable.');}
  if(a?.flags.execute&&b?.flags.execute&&a.sha256!==b.sha256){reasons.push('Executable bytes changed');alert('EXECUTABLE_BYTES_CHANGED',label+' contains different file-backed bytes.');}
  changes.push({name,occurrence,kind,fields,reasons,before:a,after:b});
 }
 if(before.sha256!==after.sha256&&!changes.some(c=>c.kind!=='unchanged'))alert('FILE_ONLY_CHANGE','Whole-file fingerprint changed with no observed section changes. Headers, padding, overlays or unsupported metadata may differ.');
 if(!before.sections.length||!after.sections.length)alert('NO_SECTION_EVIDENCE','At least one binary has no section metadata; section comparison is incomplete.');
 return {compatible,identical:before.sha256===after.sha256,changes,alerts};
}
