import { buildSilentTrace, type SilentWitness } from "../src/silent/sha-trace.ts";

function bytes(seed: number, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let s = seed >>> 0;
  for (let i = 0; i < len; i += 1) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    out[i] = (s >>> 24) & 0xff;
  }
  return out;
}

export function fixtureWitness(opts: { amountIn?: bigint; amount1?: bigint; amount2?: bigint; withdraw?: bigint } = {}): SilentWitness {
  const amount1 = opts.amount1 ?? 123456789n;
  const amount2 = opts.amount2 ?? 987654321n;
  const withdraw = opts.withdraw ?? 5000000n;
  const amountIn = opts.amountIn ?? amount1 + amount2 + withdraw;
  const siblings = Array.from({ length: 19 }, (_, i) => bytes(0x100 + i * 37, 32));
  const bits = Array.from({ length: 19 }, (_, i) => ((i * 7 + 3) >>> 1) & 1);
  return {
    sk: bytes(0x11, 32),
    rho: bytes(0x22, 28),
    amountIn,
    path: { siblings, bits },
    amount1,
    amount2,
    withdraw,
    ad1: bytes(0x33, 32),
    ad2: bytes(0x44, 32),
  };
}

export function fixtureTrace(seed = 0x51e17) {
  const witness = fixtureWitness();
  return { witness, trace: buildSilentTrace(witness, { seed }) };
}
