import { AIR_SHARD_CONSTRAINTS } from "./air-shards.ts";
import { buildSilentScriptData } from "./script-data.ts";
import { buildAirConstraints, evalAirNode } from "./air-expr.ts";
import { silentClaimSpecs } from "./deep.ts";
import { k4Add, k4Inv, k4Mul, K4_ZERO, type K4 } from "./fastfield.ts";
import type { SilentProof } from "./proof.ts";
import type { SilentPublic } from "./sha-trace.ts";

const { constraints: ALL_CONSTRAINTS } = buildAirConstraints();
const SPECS = silentClaimSpecs();

function claimMap(proof: SilentProof): Map<string, K4> {
  const map = new Map<string, K4>();
  SPECS.forEach((sp, i) => map.set(`${sp.offset}:${sp.column}`, proof.claims[i]!));
  return map;
}

function alphaPowers(alpha: K4): K4[] {
  const out: K4[] = [];
  let ap: K4 = [1, 0, 0, 0];
  for (let i = 0; i < 180; i += 1) {
    out.push(ap);
    ap = k4Mul(ap, alpha);
  }
  return out;
}

export function computeAirPartialValues(proof: SilentProof, pub: SilentPublic, seed: Uint8Array): bigint[] {
  const data = buildSilentScriptData(proof, pub, seed);
  const map = claimMap(proof);
  const claim = (col: number, offset: number): K4 => {
    const v = map.get(`${offset}:${col}`);
    if (!v) throw new Error(`air partial claim ${col}@${offset}`);
    return v;
  };
  const vals = ALL_CONSTRAINTS.map((nd) => evalAirNode(nd, claim, pub));
  const apows = alphaPowers(data.alpha);
  const pack = (v: K4): bigint => {
    let out = 0n;
    for (let i = 0; i < 4; i += 1) out += BigInt(v[i]!) * (1n << (72n * BigInt(i)));
    return out;
  };
  return AIR_SHARD_CONSTRAINTS.map((ids) => {
    let acc: K4 = K4_ZERO;
    for (const id of ids) acc = k4Add(acc, k4Mul(vals[id]!, apows[id]!));
    return pack(acc);
  });
}

export function airPartialsBytes(values: bigint[]): Uint8Array {
  if (values.length !== AIR_SHARD_CONSTRAINTS.length) throw new Error("air partials count");
  const out = new Uint8Array(values.length * 36);
  values.forEach((v, i) => {
    let n = v;
    for (let j = 0; j < 36; j += 1) {
      out[i * 36 + j] = Number(n & 0xffn);
      n >>= 8n;
    }
  });
  return out;
}

export function computeAirIdentity(proof: SilentProof, pub: SilentPublic, seed: Uint8Array): { C: K4; rhs: K4; ok: boolean } {
  const data = buildSilentScriptData(proof, pub, seed);
  const map = claimMap(proof);
  const claim = (col: number, offset: number): K4 => {
    const v = map.get(`${offset}:${col}`);
    if (!v) throw new Error(`air identity claim ${col}@${offset}`);
    return v;
  };
  const vals = ALL_CONSTRAINTS.map((nd) => evalAirNode(nd, claim, pub));
  const apows = alphaPowers(data.alpha);
  let C: K4 = K4_ZERO;
  for (let i = 0; i < 180; i += 1) C = k4Add(C, k4Mul(vals[i]!, apows[i]!));
  const z = data.z;
  const T = 4096;
  const kpow = (base: K4, e: bigint): K4 => {
    let acc: K4 = [1, 0, 0, 0];
    let b = base;
    let n = e;
    while (n > 0n) {
      if (n & 1n) acc = k4Mul(acc, b);
      b = k4Mul(b, b);
      n >>= 1n;
    }
    return acc;
  };
  const zInv = k4Inv(z);
  const zT = k4Add(kpow(z, BigInt(T / 2)), kpow(zInv, BigInt(T / 2)));
  let sum: K4 = K4_ZERO;
  for (let i = 0; i < 4; i += 1) sum = k4Add(sum, k4Mul(kpow(z, BigInt((i * 3 * T) / 4)), proof.qtSamples[i]!));
  const Q = k4Mul(sum, kpow(zInv, BigInt(T)));
  const rhs = k4Mul(zT, Q);
  const ok = C.every((v, i) => v === rhs[i]);
  return { C, rhs, ok };
}
