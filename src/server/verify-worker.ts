// Off-event-loop Suite-1 and Ed25519 point/subgroup verification (review 02/03 ruling c).
// Pure functions: no store access.
import { parentPort } from 'node:worker_threads';
import { checkSigningPublicsRaw, suite1Verify } from '../core/crypto.ts';

type Job =
  | { id: number; op?: 'verify'; ed: Uint8Array; ml: Uint8Array; M: Uint8Array; sig: Uint8Array }
  | { id: number; op: 'checkBundle'; ed: Uint8Array; ml: Uint8Array };

parentPort!.on('message', (m: Job) => {
  let ok = false;
  try {
    ok = m.op === 'checkBundle' ? checkSigningPublicsRaw(m.ed, m.ml) : suite1Verify(m.ed, m.ml, m.M, m.sig);
  } catch {
    ok = false;
  }
  parentPort!.postMessage({ id: m.id, ok });
});
