import {inspect, compare} from './binary.mjs';
import {evaluate} from './policy.mjs';

self.onmessage = async ({data: {id, before, after, policy}}) => {
  try {
    const a = await inspect(before);
    const b = await inspect(after);
    self.postMessage({id, result: {schema: 'binarydelta/v1', before: a, after: b, ...compare(a,b), policy: evaluate(a,b,policy), appliedPolicy: policy ?? {}}});
  } catch (error) {
    self.postMessage({id, error: error.message || 'Could not inspect these files.'});
  }
};
