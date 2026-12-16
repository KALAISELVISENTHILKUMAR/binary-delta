import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {inspect,compare,MAX_BYTES} from './binary.mjs';
import {fixture} from './fixtures.mjs';

for(const format of ['ELF','PE','Mach-O']){
 for(const bits of [32,64]){
  test(format+' '+bits+' headers, hashes and permission diff',async()=>{
   const a=fixture(format,false,{bits}),b=fixture(format,true,{bits});
   const x=await inspect(a), y=await inspect(b);
   assert.equal(x.format,format);assert.equal(x.bits,bits);assert.equal(x.endian,'little');
   assert.equal(x.sha256,createHash('sha256').update(a).digest('hex'));
   assert.equal(x.sections[0].sha256,createHash('sha256').update(a.subarray(512,516)).digest('hex'));
   assert.equal(x.sections[0].address,'0x1000');
   assert.deepEqual(x.sections[0].flags,{read:true,write:false,execute:true});
   const result=compare(x,y);assert.equal(result.compatible,true);assert.equal(result.identical,false);
   assert.deepEqual(result.changes[0].fields,['sha256','flags']);
   assert.deepEqual(result.alerts.map(a=>a.code),['WRITABLE_EXECUTABLE_ADDED','EXECUTABLE_BYTES_CHANGED']);
   if(format==='ELF'){
    const bss=x.sections.find(s=>s.name==='.bss');assert.equal(bss.memorySize,'64');assert.equal(bss.sha256,null);
   }
  });
 }
 test(format+' rejects truncated tables or section data',async()=>{
  for(const len of [4,24,128,514])await assert.rejects(inspect(fixture(format).subarray(0,len)));
 });
}
for(const format of ['ELF','Mach-O']){
 for(const bits of [32,64]){
  test(format+' '+bits+' big-endian byte order',async()=>{
   const x=await inspect(fixture(format,false,{bits,bigEndian:true}));
   assert.equal(x.endian,'big');assert.equal(x.bits,bits);assert.equal(x.sections[0].offset,512);
  });
 }
}
test('identical bytes vs file-only bytes vs changed target',async()=>{
 const x=await inspect(fixture()), b=fixture(), y=await inspect(b), z=await inspect(fixture('PE'));
 assert.equal(compare(x,y).identical,true);assert.equal(compare(x,y).alerts.length,0);
 b[639]=22;assert.equal(compare(x,await inspect(b)).alerts[0].code,'FILE_ONLY_CHANGE');
 assert.equal(compare(x,z).compatible,false);assert.equal(compare(x,z).alerts[0].code,'TARGET_CHANGED');
});
test('duplicate section labels preserve occurrences, additions and removals',async()=>{
 const x=await inspect(fixture()), item=x.sections[0], other={...item,name:'.new'};
 const y={...x,sections:[item,{...item,address:'0x2'},other]};
 const z={...x,sections:[item,{...item,address:'0x3'},x.sections[2]]};
 const result=compare(y,z);
 assert.equal(result.changes[1].occurrence,2);
 assert.deepEqual(result.changes.map(c=>c.kind),['unchanged','changed','removed','added']);
});
test('invalid magic, oversize and universal Mach-O',async()=>{
 await assert.rejects(inspect(new Uint8Array(8)),/Not a supported/);
 await assert.rejects(inspect(new Uint8Array(MAX_BYTES+1)),/32 MiB/);
 await assert.rejects(inspect(Uint8Array.from([0xca,0xfe,0xba,0xbe])),/Universal Mach-O/);
});
test('malformed ELF name index and unsafe 64-bit offsets',async()=>{
 const a=fixture(),b=fixture();
 new DataView(a.buffer).setUint32(128,4096,true);
 new DataView(b.buffer).setBigUint64(40,1n<<62n,true);
 await assert.rejects(inspect(a),/name index/);
 await assert.rejects(inspect(b),/numeric bounds/);
});
test('invalid PE section size and Mach-O command width',async()=>{
 const a=fixture('PE'),b=fixture('Mach-O');
 new DataView(a.buffer).setUint32(0x98+112+16,1024,true);
 new DataView(b.buffer).setUint32(36,9,true);
 await assert.rejects(inspect(a),/exceeds file bounds/);
 await assert.rejects(inspect(b),/load command size/);
});
test('fixed-seed malformed-input corpus stays bounded',async()=>{
 let seed=0x51bf23,parsed=0,rejected=0;
 const random=()=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed;};
 for(const format of ['ELF','PE','Mach-O']){
  for(let i=0;i<500;i++){
   const sample=fixture(format);
   for(let j=0;j<6;j++)sample[random()%sample.length]=random()>>>24;
   try{await inspect(sample);parsed++;}catch(error){
    assert.equal(error.constructor,Error);
    assert.match(error.message,/bounds|name|invalid|truncat|section|not a supported|command|header|number|not supported/i);
    rejected++;
   }
  }
 }
 assert.equal(parsed+rejected,1500);assert.ok(parsed&&rejected);
});
