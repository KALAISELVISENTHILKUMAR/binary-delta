// Small structural fixtures with inert payloads; intentionally not loadable programs.
export function fixture(format='ELF',variant=false,{bits=64,bigEndian=false}={}){
 const bytes=new Uint8Array(640), d=new DataView(bytes.buffer), wide=bits===64, le=!bigEndian;
 const put=(p,w,n)=>{ if(w===8)d.setBigUint64(p,BigInt(n),le);else if(w===4)d.setUint32(p,n,le);else if(w===2)d.setUint16(p,n,le);else d.setUint8(p,n); };
 const string=(p,s)=>bytes.set(new TextEncoder().encode(s),p);
 bytes.set([1,2,3,variant?5:4],512);
 if(format==='ELF'){
  bytes.set([127,69,76,70,wide?2:1,le?1:2,1]);
  put(16,2,2);put(18,2,wide?62:le?3:20);put(20,4,1);
  put(24,wide?8:4,4096);put(wide?40:32,wide?8:4,64);
  put(wide?52:40,2,wide?64:52);
  const stride=wide?64:40;put(wide?58:46,2,stride);put(wide?60:48,2,4);put(wide?62:50,2,3);
  const w=wide?8:4;
  function section(i,name,type,flag,addr,ofs,size){
   const p=64+i*stride;
   put(p,4,name);put(p+4,4,type);put(p+8,w,flag);put(p+(wide?16:12),w,addr);put(p+(wide?24:16),w,ofs);put(p+(wide?32:20),w,size);
  }
  section(1,1,1,variant?7:6,4096,512,4);
  section(2,7,8,3,8192,0,64);
  section(3,12,3,0,0,544,22);string(544,'\0.text\0.bss\0.shstrtab\0');
 }else if(format==='PE'){
  if(bigEndian)throw Error('PE is little-endian.');
  string(0,'MZ');put(0x3c,4,0x80);put(0x80,4,0x4550);put(0x84,2,wide?34404:332);put(0x86,2,1);
  const n=wide?112:96;put(0x94,2,n);put(0x98,2,wide?0x20b:0x10b);put(0xa8,4,4096);
  const s=0x98+n;string(s,'.text');put(s+8,4,4);put(s+12,4,4096);put(s+16,4,4);put(s+20,4,512);put(s+36,4,variant?0xe0000020:0x60000020);
 }else if(format==='Mach-O'){
  put(0,4,wide?0xfeedfacf:0xfeedface);put(4,4,wide?16777228:le?7:18);put(12,4,2);put(16,4,1);
  const h=wide?32:28, sh=wide?72:56, stride=wide?80:68, w=wide?8:4;
  put(20,4,sh+stride);put(h,4,wide?25:1);put(h+4,4,sh+stride);string(h+8,'__TEXT');
  put(h+(wide?60:44),4,variant?7:5);put(h+(wide?64:48),4,1);
  const s=h+sh;string(s,'__text');string(s+16,'__TEXT');put(s+32,w,4096);put(s+32+w,w,4);put(s+(wide?48:40),4,512);
 }else throw Error('Unknown fixture format');
 return bytes;
}
