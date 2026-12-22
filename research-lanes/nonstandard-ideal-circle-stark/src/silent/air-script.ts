/**
 * Script AIR kernels: each shard evaluates a subset of the 180 canonical
 * constraints at z, computes its alpha-weighted partial sum, and binds it to
 * the AIR partials carrier. The final AIR kernel checks sum(partials) = Z_T(z) Q(z).
 */
import {
  buildAirConstraints,
  type AirNode,
  type PubDigestLimb,
  airPubLimbsUsed,
} from "./air-expr.ts";
import {
  AIR_KERNEL_BASE,
  AIR_PARTIALS_BYTES,
  AIR_PARTIALS_INPUT,
  DATA_A_CLAIM_BASE,
  DATA_A_CLAIM_CHUNKS,
  DATA_A_CLAIM_CNT_PER_CHUNK,
  DATA_A_LAST_CLAIM_CHUNK_COUNT,
  DATA_B_HEADER_INPUT,
  HEADER_B_LEN,
  PUB_BYTES,
  PUB_INPUT,
  pushDataRaw,
} from "./layout.ts";
import { AIR_SHARD_CONSTRAINTS } from "./air-shards.ts";
import { carrierDataOps } from "./script-io.ts";
import { silentClaimSpecs } from "./deep.ts";
import {
  FN_Q,
  KADD_BODY,
  KSCALE_BODY,
  KMUL_BODY,
  KRED_BODY,
  KSUB_BODY,
  PACK16_BODY,
  CMPOW_BODY,
  compileAsm,
  defineFn,
  invoke,
  pushNum,
  type StackExprBuilder,
} from "./script.ts";
import { StackVm } from "./stack-vm.ts";

const AIR_FNS = {
  PACK16: FN_Q.PACK16,
  KRED: FN_Q.KRED,
  KMUL: FN_Q.KMUL,
  KADD: FN_Q.KADD,
  KSUB: FN_Q.KSUB,
  KSCALE: FN_Q.KSCALE,
  CMPOW: FN_Q.CMPOW,
};

export function airDefs(): string {
  return [
    defineFn(PACK16_BODY, AIR_FNS.PACK16),
    defineFn(KRED_BODY, AIR_FNS.KRED),
    defineFn(KMUL_BODY, AIR_FNS.KMUL),
    defineFn(KADD_BODY, AIR_FNS.KADD),
    defineFn(KSUB_BODY, AIR_FNS.KSUB),
    defineFn(KSCALE_BODY, AIR_FNS.KSCALE),
    defineFn(CMPOW_BODY, AIR_FNS.CMPOW),
  ].join("\n");
}

const { constraints: ALL_CONSTRAINTS } = buildAirConstraints();
const SPECS = silentClaimSpecs();
const CLAIM_INDEX = new Map<string, number>();
SPECS.forEach((s, i) => CLAIM_INDEX.set(`${s.offset}:${s.column}`, i));

function claimLoadAsm(col: number, offset: number): string {
  const idx = CLAIM_INDEX.get(`${offset}:${col}`);
  if (idx === undefined) throw new Error(`air claim ${col}@${offset}`);
  const chunk = Math.floor(idx / DATA_A_CLAIM_CNT_PER_CHUNK);
  const within = idx % DATA_A_CLAIM_CNT_PER_CHUNK;
  const count = chunk === DATA_A_CLAIM_CHUNKS - 1 ? DATA_A_LAST_CLAIM_CHUNK_COUNT : DATA_A_CLAIM_CNT_PER_CHUNK;
  const len = count * 16;
  const input = DATA_A_CLAIM_BASE + chunk;
  return `<${input}> OP_INPUTBYTECODE
${carrierDataOps(len)}
<${within * 16}> OP_SPLIT OP_NIP <16> OP_SPLIT OP_DROP
${invoke(AIR_FNS.PACK16)}`;
}

function nodeKey(n: AirNode): string {
  return JSON.stringify(n);
}

interface CompileCtx {
  vm: StackVm;
  claims: Map<string, string>;
  preludes: Map<AirNode, string>;
  pubLimbs: Map<string, string>;
  pubW: [string, string] | null;
}

function claimKey(node: { col: number; offset: number }): string {
  return `${node.offset}:${node.col}`;
}

function collectClaims(root: AirNode, out: Set<string>): void {
  const seen = new Set<AirNode>();
  const walk = (n: AirNode): void => {
    if (seen.has(n)) return;
    seen.add(n);
    switch (n.t) {
      case "claim":
        out.add(claimKey(n));
        break;
      case "add":
      case "sub":
      case "mul":
        walk(n.a);
        walk(n.b);
        break;
      case "scale":
        walk(n.a);
        break;
      case "pubscale":
        walk(n.a);
        break;
      default:
        break;
    }
  };
  walk(root);
}

function collectPubLimbs(root: AirNode, out: Map<string, PubDigestLimb>): void {
  const walk = (n: AirNode): void => {
    if (n.t === "pubscale") {
      out.set(JSON.stringify(n.limb), n.limb);
      walk(n.a);
    } else if (n.t === "add" || n.t === "sub" || n.t === "mul") {
      walk(n.a);
      walk(n.b);
    } else if (n.t === "scale") {
      walk(n.a);
    }
  };
  walk(root);
}

function collectNodes(root: AirNode, stopAt: Set<AirNode>, out: Set<AirNode>): void {
  const seen = new Set<AirNode>();
  const walk = (n: AirNode): void => {
    if (seen.has(n)) return;
    seen.add(n);
    if (stopAt.has(n)) return;
    out.add(n);
    switch (n.t) {
      case "add":
      case "sub":
      case "mul":
        walk(n.a);
        walk(n.b);
        break;
      case "scale":
        walk(n.a);
        break;
      case "pubscale":
        walk(n.a);
        break;
      default:
        break;
    }
  };
  walk(root);
}

function subtreeSize(root: AirNode, stopAt: Set<AirNode>): number {
  const seen = new Set<AirNode>();
  let count = 0;
  const walk = (n: AirNode): void => {
    if (seen.has(n)) return;
    seen.add(n);
    count += 1;
    if (stopAt.has(n)) return;
    switch (n.t) {
      case "add":
      case "sub":
      case "mul":
        walk(n.a);
        walk(n.b);
        break;
      case "scale":
        walk(n.a);
        break;
      case "pubscale":
        walk(n.a);
        break;
      default:
        break;
    }
  };
  walk(root);
  return count;
}

/** Reference count for each reachable node in this expression tree (stops at preludes). */
function refCounts(root: AirNode, stopAt: Set<AirNode>): Map<AirNode, number> {
  const counts = new Map<AirNode, number>();
  const seen = new Set<AirNode>();
  const walk = (n: AirNode): void => {
    counts.set(n, (counts.get(n) ?? 0) + 1);
    if (seen.has(n)) return;
    seen.add(n);
    if (stopAt.has(n)) return;
    switch (n.t) {
      case "add":
      case "sub":
      case "mul":
        walk(n.a);
        walk(n.b);
        break;
      case "scale":
        walk(n.a);
        break;
      case "pubscale":
        walk(n.a);
        break;
      default:
        break;
    }
  };
  walk(root);
  return counts;
}

function pushConst(vm: StackVm, v: bigint): string {
  return vm.pushRaw(pushNum(v))[0]!;
}

function callScale(vm: StackVm, kEntry: string, scalar: number): string {
  const s = vm.pushRaw(pushNum(BigInt(scalar)))[0]!;
  return vm.callArgs([kEntry, s], AIR_FNS.KSCALE);
}

function evalNode(
  ctx: CompileCtx,
  node: AirNode,
  counts: Map<AirNode, number>,
  cache: Map<AirNode, string>,
): string {
  const { vm } = ctx;
  if (ctx.preludes.has(node)) return vm.pick(ctx.preludes.get(node)!);
  if (cache.has(node)) return vm.pick(cache.get(node)!);
  let result: string;
  switch (node.t) {
    case "zero":
      result = pushConst(vm, 0n);
      break;
    case "one":
      result = pushConst(vm, 1n);
      break;
    case "claim": {
      const c = ctx.claims.get(claimKey(node));
      if (!c) throw new Error(`air claim not loaded ${claimKey(node)}`);
      result = vm.pick(c);
      break;
    }
    case "pubw": {
      if (!ctx.pubW) throw new Error("air pubw not loaded");
      result = vm.pick(ctx.pubW[node.bit]);
      break;
    }
    case "pubscale": {
      const a = evalNode(ctx, node.a, counts, cache);
      const sc = ctx.pubLimbs.get(JSON.stringify(node.limb));
      if (!sc) throw new Error("air pub limb missing");
      const s = vm.pick(sc);
      result = vm.callArgs([a, s], AIR_FNS.KSCALE);
      break;
    }
    case "scale": {
      const a = evalNode(ctx, node.a, counts, cache);
      if (node.k === -1) {
        const z = pushConst(vm, 0n);
        result = vm.callArgs([z, a], AIR_FNS.KSUB);
      } else {
        result = callScale(vm, a, node.k);
      }
      break;
    }
    case "add":
    case "sub":
    case "mul": {
      const a = evalNode(ctx, node.a, counts, cache);
      const b = evalNode(ctx, node.b, counts, cache);
      const fn = node.t === "add" ? AIR_FNS.KADD : node.t === "sub" ? AIR_FNS.KSUB : AIR_FNS.KMUL;
      result = vm.callArgs([a, b], fn);
      break;
    }
  }
  const n = counts.get(node) ?? 1;
  if (n > 1) {
    // Keep one cached copy and return the top duplicate.
    vm.moveToTop(result);
    const dup = vm.dupTop();
    cache.set(node, result);
    return dup;
  }
  return result;
}

export function buildAirShardAsm(shardIndex: number): { asm: string; compiled: Uint8Array } {
  const ids = AIR_SHARD_CONSTRAINTS[shardIndex]!;
  const nodes = ids.map((i) => ALL_CONSTRAINTS[i]!);
  const vm = new StackVm();

  // Claims used by shard constraints.
  const claimKeys = new Set<string>();
  const limbMap = new Map<string, PubDigestLimb>();
  let usesPubW = false;
  for (const n of nodes) {
    collectClaims(n, claimKeys);
    collectPubLimbs(n, limbMap);
    const walkPubW = (x: AirNode): void => {
      if (x.t === "pubw") usesPubW = true;
      else if (x.t === "add" || x.t === "sub" || x.t === "mul") { walkPubW(x.a); walkPubW(x.b); }
      else if (x.t === "scale" || x.t === "pubscale") walkPubW(x.a);
    };
    walkPubW(n);
  }
  // Prelude nodes: shared across >= 2 constraints or large shared subnodes.
  const nodeConstraints = new Map<AirNode, Set<number>>();
  for (let ci = 0; ci < nodes.length; ci += 1) {
    const set = new Set<AirNode>();
    collectNodes(nodes[ci]!, new Set(), set);
    for (const nd of set) {
      let s = nodeConstraints.get(nd);
      if (!s) { s = new Set(); nodeConstraints.set(nd, s); }
      s.add(ci);
    }
  }
  const preludeCandidates: AirNode[] = [];
  for (const [nd, s] of nodeConstraints) {
    if (s.size >= 2 && nd.t !== "claim" && nd.t !== "zero" && nd.t !== "one") {
      preludeCandidates.push(nd);
    }
  }
  preludeCandidates.sort((a, b) => subtreeSize(a, new Set()) - subtreeSize(b, new Set()));
  const preludeSet = new Set(preludeCandidates);

  // Load claims into base stack.
  const claims = new Map<string, string>();
  for (const key of claimKeys) {
    const [os, cs] = key.split(":");
    const asm = claimLoadAsm(Number(cs), Number(os));
    const e = vm.pushRaw(asm)[0]!;
    claims.set(key, e);
  }

  // Load alpha from headerB.
  const hdr = vm.pushRaw(`<${DATA_B_HEADER_INPUT}> OP_INPUTBYTECODE\n${carrierDataOps(HEADER_B_LEN)}`)[0]!;
  const hdrPick = vm.pick(hdr);
  const alphaBytes = vm.op("<36> OP_SPLIT OP_DROP", 1, 1)[0]!;
  const alpha = vm.op("OP_BIN2NUM", 1, 1)[0]!;

  // Load expected partial.
  const partialsData = vm.pushRaw(`<${AIR_PARTIALS_INPUT}> OP_INPUTBYTECODE\n${carrierDataOps(AIR_PARTIALS_BYTES)}`)[0]!;
  const partialsRest = vm.pick(partialsData);
  const partialBytes = vm.op(`<${shardIndex * 36}> OP_SPLIT OP_NIP <36> OP_SPLIT OP_DROP`, 1, 1)[0]!;
  const expected = vm.op("OP_BIN2NUM", 1, 1)[0]!;
  void partialsRest;

  // Load pub-derived runtime scalars if needed.
  let pubEntry: string | null = null;
  const pubLimbs = new Map<string, string>();
  let pubW: [string, string] | null = null;
  const needPub = usesPubW || limbMap.size > 0;
  if (needPub) {
    pubEntry = vm.pushRaw(`<${PUB_INPUT}> OP_INPUTBYTECODE\n${carrierDataOps(PUB_BYTES)}`)[0]!;
  }
  if (usesPubW) {
    const pb = vm.pick(pubEntry!);
    const wb = vm.op("<160> OP_SPLIT OP_NIP <8> OP_SPLIT OP_DROP", 1, 1)[0]!;
    const wbytes = vm.pick(wb);
    const wn = vm.op("OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM", 1, 1)[0]!;
    const w0 = vm.op("OP_DUP <268435456> OP_MOD", 1, 2);
    // w0 result: stack bottom n, top w0. Keep n and derive w1.
    const nEntry = w0[0]!;
    const w0Entry = w0[1]!;
    const nTop = vm.pick(nEntry);
    const w1Entry = vm.op("<268435456> OP_DIV", 1, 1)[0]!;
    void wn; void pb; void wbytes;
    pubW = [w0Entry, w1Entry];
  }
  for (const [key, limb] of limbMap) {
    const base = 32 + 32 * limb.digest;
    const word = (limb.group === "aw" ? limb.index : limb.index + 4) * 4;
    const off = base + word + (limb.half === "lo" ? 2 : 0);
    const p = vm.pick(pubEntry!);
    const two = vm.op(`<${off}> OP_SPLIT OP_NIP <2> OP_SPLIT OP_DROP`, 1, 1)[0]!;
    const num = vm.op("OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM", 1, 1)[0]!;
    void two;
    pubLimbs.set(key, num);
  }

  const ctx: CompileCtx = { vm, claims, preludes: new Map(), pubLimbs, pubW };
  const baseKeep = new Set<string>();
  for (const e of claims.values()) baseKeep.add(e);
  baseKeep.add(alpha);
  baseKeep.add(expected);
  for (const e of pubLimbs.values()) baseKeep.add(e);
  if (pubW) { baseKeep.add(pubW[0]); baseKeep.add(pubW[1]); }

  // Materialize shared prelude values.
  for (const nd of preludeCandidates) {
    const counts = refCounts(nd, preludeSet);
    const cache = new Map<AirNode, string>();
    const e = evalNode(ctx, nd, counts, cache);
    // Clean caches, keep prelude result.
    const keep = new Set(baseKeep);
    keep.add(e);
    for (const p of ctx.preludes.values()) keep.add(p);
    vm.dropAllExcept(keep);
    if (vm.stack[vm.stack.length - 1] !== e) throw new Error("prelude result not top");
    ctx.preludes.set(nd, e);
    baseKeep.add(e);
  }

  // Evaluate constraints in descending order with Horner in alpha.
  const sorted = [...ids].sort((a, b) => a - b);
  const evalConstraint = (idx: number): string => {
    const nd = ALL_CONSTRAINTS[idx]!;
    const counts = refCounts(nd, preludeSet);
    const cache = new Map<AirNode, string>();
    return evalNode(ctx, nd, counts, cache);
  };
  const basePersistent = new Set(baseKeep);
  let acc = evalConstraint(sorted[sorted.length - 1]!);
  vm.dropAllExcept(new Set([...basePersistent, acc]));
  for (let pos = sorted.length - 2; pos >= 0; pos -= 1) {
    const idx = sorted[pos]!;
    const nextIdx = sorted[pos + 1]!;
    const gap = nextIdx - idx;
    const cRes = evalConstraint(idx);
    let ap: string;
    if (gap === 1) {
      ap = vm.pick(alpha);
    } else {
      const one = pushConst(vm, 1n);
      const a2 = vm.pick(alpha);
      const exp = vm.pushRaw(pushNum(BigInt(gap)))[0]!;
      ap = vm.callArgs([one, a2, exp], AIR_FNS.CMPOW);
    }
    const accPick = vm.pick(acc);
    const prod = vm.callArgs([ap, accPick], AIR_FNS.KMUL);
    const sum = vm.callArgs([prod, cRes], AIR_FNS.KADD);
    vm.dropAllExcept(new Set([...basePersistent, sum]));
    acc = sum;
  }
  // alpha^{firstIdx}
  const first = sorted[0]!;
  let partial = acc;
  if (first > 0) {
    const one = pushConst(vm, 1n);
    const a2 = vm.pick(alpha);
    const exp = vm.pushRaw(pushNum(BigInt(first)))[0]!;
    const p0 = vm.callArgs([one, a2, exp], AIR_FNS.CMPOW);
    const accPick = vm.pick(acc);
    partial = vm.callArgs([p0, accPick], AIR_FNS.KMUL);
  }
  void hdr; void hdrPick; void alphaBytes;
  // Compare with expected partial.
  const p1 = vm.pick(partial);
  const e1 = vm.pick(expected);
  vm.op("OP_NUMEQUALVERIFY", 2, 0);
  const body = vm.finishWithTrue(true);
  const asm = `${airDefs()}\n${body}`;
  return { asm, compiled: compileAsm(asm) };
}

export function airShardUnlock(shardIndex: number): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildAirShardAsm(shardIndex);
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}

export function airPartialsData(proofPartialValues: bigint[]): Uint8Array {
  if (proofPartialValues.length !== AIR_SHARD_CONSTRAINTS.length) throw new Error("air partials count");
  const out = new Uint8Array(AIR_PARTIALS_BYTES);
  proofPartialValues.forEach((v, i) => {
    let n = v;
    for (let j = 0; j < 36; j += 1) {
      out[i * 36 + j] = Number(n & 0xffn);
      n >>= 8n;
    }
  });
  return out;
}


