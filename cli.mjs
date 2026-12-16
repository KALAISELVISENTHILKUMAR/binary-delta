#!/usr/bin/env node
import {lstat, open} from 'node:fs/promises';
import {constants} from 'node:fs';
import {evaluate,sealEvidence,verifyEvidence} from './policy.mjs';
import {inspect, compare, MAX_BYTES} from './binary.mjs';

async function loadBytes(path, cap = MAX_BYTES) {
  if (!(await lstat(path)).isFile()) throw new Error('Expected a regular file, not a link or device.');
  const source = await open(path, constants.O_RDONLY | (constants.O_NONBLOCK || 0) | (constants.O_NOFOLLOW || 0));
  try {
    const stat = await source.stat();
    if (!stat.isFile() || stat.size > cap || stat.size === 0) {
      throw new Error('Expected a nonempty regular file within the size limit.');
    }
    const data = Buffer.alloc(stat.size);
    let count = 0;
    while (count < stat.size) {
      const result = await source.read(data, count, stat.size - count, count);
      if (!result.bytesRead) throw new Error('Input shrank while reading.');
      count += result.bytesRead;
    }
    if ((await source.read(Buffer.alloc(1), 0, 1, count)).bytesRead) {
      throw new Error('Input grew while reading.');
    }
    const end = await source.stat();
    if (end.mtimeMs !== stat.mtimeMs || end.ctimeMs !== stat.ctimeMs) {
      throw new Error('Input changed while reading.');
    }
    return data;
  } finally {
    await source.close();
  }
}

async function main() {
  const [mode, ...params] = process.argv.slice(2);
  if (mode === '--help') {
    console.log('Usage: node cli.mjs inspect FILE | compare BASE CANDIDATE | gate BASE CANDIDATE [--identical] [--policy FILE] | verify RECEIPT');
    return;
  }
  if (mode === 'inspect' && params.length === 1) {
    console.log(JSON.stringify(await inspect(await loadBytes(params[0])), null, 2));
    return;
  }
  if (mode === 'verify' && params.length === 1) {
    const valid = await verifyEvidence(JSON.parse((await loadBytes(params[0],16*1024*1024)).toString('utf8')));
    console.log(JSON.stringify({checksumValid: valid}));
    if (!valid) process.exitCode = 1;
    return;
  }
  const [base, candidate, ...args] = params;
  if (!base || !candidate || !['compare','gate'].includes(mode) || (mode==='compare' && args.length)) {
    throw new Error('Invalid arguments. See --help.');
  }
  let policy = {}, identical = false, policyPath;
  for (let i=0; i<args.length; i++) {
    if (args[i]==='--identical' && !identical) identical = true;
    else if (args[i]==='--policy' && !policyPath && args[i+1] && !args[i+1].startsWith('--')) policyPath = args[++i];
    else throw new Error('Invalid gate option. See --help.');
  }
  if (policyPath) {
    policy = JSON.parse((await loadBytes(policyPath,1024*1024)).toString('utf8'));
    if (!policy || typeof policy!=='object' || Array.isArray(policy)) throw new Error('Release policy must be a JSON object.');
  }
  if (identical) policy = {...policy,identical:true};
  const before=await inspect(await loadBytes(base)), after=await inspect(await loadBytes(candidate));
  const report={schema:'binarydelta/v1',before,after,...compare(before,after)};
  if (mode==='gate') {
    report.policy=evaluate(before,after,policy);
    report.appliedPolicy=policy;
    if (report.policy.decision==='HOLD') process.exitCode=1;
  }
  console.log(JSON.stringify(await sealEvidence(report)));
}
main().catch(error => {
  console.error('BinaryDelta:', error.message);
  process.exitCode = 2;
});
