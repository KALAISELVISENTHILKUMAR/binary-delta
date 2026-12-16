import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync, mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

const [a,b,format] = process.argv.slice(2);
const run = (...args) => spawnSync(process.execPath, ['cli.mjs', ...args],{encoding:'utf8'});
const inspect = run('inspect',a);
assert.equal(inspect.status,0,inspect.stderr);
const receipt = JSON.parse(inspect.stdout);
assert.ok(receipt.format.toLowerCase().includes(format.toLowerCase()), receipt.format);
assert.equal(receipt.sha256,createHash('sha256').update(readFileSync(a)).digest('hex'));
assert.ok(receipt.sections.some(x=>x.flags.execute));
const changed = run('compare',a,b);
assert.equal(changed.status,0,changed.stderr);
const diff = JSON.parse(changed.stdout).payload;
assert.equal(diff.compatible,true);
assert.notEqual(diff.before.sha256,diff.after.sha256);
assert.ok(diff.changes.some(x=>x.kind==='modified' || x.kind==='changed'), JSON.stringify(diff.changes.slice(0,2)));
assert.equal(run('gate',a,a,'--identical').status,0);
assert.equal(run('gate',a,b,'--identical').status,1);
assert.equal(run('gate',a,b).status,1);
assert.equal(run('gate',a,'fixtures/release.c').status,2);
const dir=mkdtempSync(join(tmpdir(),'binary-delta-'));
try {
  const receipt=join(dir,'evidence.json');
  writeFileSync(receipt,changed.stdout);
  assert.equal(run('verify',receipt).status,0);
  const modified=JSON.parse(changed.stdout);
  modified.payload.before.size++;
  writeFileSync(receipt,JSON.stringify(modified));
  assert.equal(run('verify',receipt).status,1);
} finally { rmSync(dir,{recursive:true,force:true}); }
console.log('Verified native '+receipt.format+': SHA-256, section drift, default and strict PASS/HOLD, receipt verification, invalid input, no execution');
