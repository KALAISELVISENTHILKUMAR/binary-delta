import {test} from 'node:test';
import assert from 'node:assert/strict';
import {fixture} from './fixtures.mjs';
import {inspect} from './binary.mjs';
import {evaluate,sealEvidence,verifyEvidence} from './policy.mjs';

const base=await inspect(fixture());
async function changed(at=512){
 const bytes=fixture();bytes[at]^=1;return inspect(bytes);
}
const hold=(report,code)=>{
 assert.equal(report.decision,'HOLD');
 assert.ok(report.checks.some(f=>f.code===code&&!f.pass),JSON.stringify(report));
};
function approval(a,b){
 return {schema:'binarydelta-policy/v1',baselineSha256:a.sha256,candidateSha256:b.sha256,
   allowedExecutableChanges:[{name:a.sections[0].name,occurrence:1,beforeSha256:a.sections[0].sha256,afterSha256:b.sections[0].sha256}]};
}
test('valid unchanged release passes exact-byte policy',()=>{
 assert.equal(evaluate(base,base,{identical:true}).decision,'PASS');
});
test('ordinary executable drift is held by default and exact digest-pinned approval can pass',async()=>{
 const b=await changed();
 hold(evaluate(base,b),'UNREVIEWED_EXECUTABLE_CHANGE');
 const pass=evaluate(base,b,approval(base,b));assert.equal(pass.decision,'PASS');
 assert.ok(pass.checks.some(c=>c.code==='EXACT_APPROVALS_USED'&&c.pass));
 hold(evaluate(base,b,{...approval(base,b),identical:true}),'IDENTICAL');
});
test('pin mismatch and approval digest mismatch prevent PASS',async()=>{
 const b=await changed(), policy=approval(base,b);
 hold(evaluate(base,b,{...policy,candidateSha256:base.sha256}),'CANDIDATE_PIN');
 policy.allowedExecutableChanges[0].afterSha256='f'.repeat(64);
 hold(evaluate(base,b,policy),'STALE_APPROVAL');
});
test('W+X and executable layout changes never get approval bypass',async()=>{
 const b=await inspect(fixture('ELF',true));
 hold(evaluate(base,b,approval(base,b)),'NO_WRITABLE_EXECUTABLE');
 hold(evaluate(base,b,approval(base,b)),'UNREVIEWED_EXECUTABLE_CHANGE');
});
test('wrong target and header entry drift fail closed',async()=>{
 hold(evaluate(base,await inspect(fixture('PE'))),'TARGET');
 hold(evaluate(base,{...base,entry:'0x42'}),'ENTRY');
});
test('sectionless and malformed reports fail closed',()=>{
 hold(evaluate(base,{...base,sections:[]}),'SECTION_EVIDENCE');
 hold(evaluate(base,{...base,sections:[]}),'EXECUTABLE_EVIDENCE');
 hold(evaluate(base,{...base,sha256:'bad'}),'INVALID_REPORT');
});
test('unassigned whole-file drift requires exact pins',async()=>{
 const b=await changed(639);
 hold(evaluate(base,b),'UNASSIGNED_FILE_DRIFT');
 assert.equal(evaluate(base,b,{baselineSha256:base.sha256,candidateSha256:b.sha256}).decision,'PASS');
});
test('unrecognized, unpinned, and duplicate policy inputs fail closed',async()=>{
 const b=await changed(),p=approval(base,b);
 hold(evaluate(base,b,{typo:true}),'INVALID_POLICY');
 hold(evaluate(base,b,{allowedExecutableChanges:p.allowedExecutableChanges}),'INVALID_POLICY');
 hold(evaluate(base,b,{...p,allowedExecutableChanges:[...p.allowedExecutableChanges,...p.allowedExecutableChanges]}),'INVALID_POLICY');
});
test('evidence checksums are deterministic across key order and detect changes',async()=>{
 const a=await sealEvidence({z:7,a:[{c:2,a:true},null]});
 const b=await sealEvidence({a:[{a:true,c:2},null],z:7});
 assert.equal(a.checksum,b.checksum); assert.equal(await verifyEvidence(a),true);
 assert.equal(await verifyEvidence({...a,payload:{...a.payload,z:8}}),false);
 assert.equal(await verifyEvidence({...a,algorithm:'MD5'}),false);
 assert.equal(await verifyEvidence({...a,schema:'wrong-version'}),false);
});
test('receipts snapshot data and refuse non-JSON or unbounded structures',async()=>{
 const payload={a:1}, sealing=sealEvidence(payload);payload.a=3;
 const receipt=await sealing;assert.equal(receipt.payload.a,1);
 await assert.rejects(sealEvidence({a:undefined}),/JSON values/);
 await assert.rejects(sealEvidence({a:Infinity}),/JSON values/);
 const recursive={};recursive.itself=recursive;
 await assert.rejects(sealEvidence(recursive),/structural budget/);
 assert.equal(await verifyEvidence({...receipt,payload:recursive}),false);
});
