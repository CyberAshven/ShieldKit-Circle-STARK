/**
 * Nullifier-tree insert kernel (NF_PATH_INPUT): verifies that output-0's
 * nullifierRoot is the depth-128 sparse-tree root obtained by inserting nf at
 * the leaf position keyed by nf's little-endian bits, from input-0's root.
 */
import {
  NF_PATH_INPUT,
  PUB_BYTES,
  PUB_INPUT,
  pushDataRaw,
} from "./layout.ts";
import { carrierDataOps } from "./script-io.ts";
import { StackVm } from "./stack-vm.ts";
import { MERKLE_WALK_KEY_BODY } from "./pool-covenant.ts";
import { compileAsm, defineFn, pushBytes } from "./script.ts";

const WALK_FN_INDEX = 30;

export function buildNfKernelAsm(): { asm: string; compiled: Uint8Array } {
  const vm = new StackVm();
  vm.stack = ["nfPath"];
  const nfPath = "nfPath";
  const slice = (entry: string, off: number, len: number): string => {
    vm.pick(entry);
    return vm.op(`<${off}> OP_SPLIT OP_NIP <${len}> OP_SPLIT OP_DROP`, 1, 1)[0]!;
  };
  const eqVerify = (a: string, b: string): void => {
    vm.opArgs([vm.pick(a), vm.pick(b)], "OP_EQUALVERIFY", 0);
  };
  // Check nfPath is exactly 4096 bytes.
  {
    const copy = vm.pick(nfPath);
    const parts = vm.op("OP_SIZE", 1, 2);
    const want = vm.pushRaw("<4096>")[0]!;
    vm.opArgs([parts[1]!, want], "OP_NUMEQUALVERIFY", 0);
    vm.opArgs([parts[0]!], "OP_DROP", 0);
    void copy;
  }
  const pubData = vm.pushRaw(`<${PUB_INPUT}> OP_INPUTBYTECODE\n${carrierDataOps(PUB_BYTES)}`)[0]!;
  const nf = slice(pubData, 64, 32);
  const oldCommit = vm.pushRaw("OP_0 OP_UTXOTOKENCOMMITMENT")[0]!;
  const oldNfRoot = slice(oldCommit, 96, 32);
  const newCommit = vm.pushRaw("OP_0 OP_OUTPUTTOKENCOMMITMENT")[0]!;
  const newNfRoot = slice(newCommit, 96, 32);
  const zero32 = vm.pushRaw(pushBytes(new Uint8Array(32)))[0]!;
  vm.pick(nf);
  const nfKey = vm.op("<0x00> OP_CAT OP_BIN2NUM", 1, 1)[0]!;
  const walk = (leaf: string, key: string, path: string): string => {
    const l = vm.pick(leaf);
    const k = vm.pick(key);
    const p = vm.pick(path);
    return vm.callArgs([l, k, p], WALK_FN_INDEX);
  };
  const r0 = walk(zero32, nfKey, nfPath);
  eqVerify(r0, oldNfRoot);
  const r1 = walk(nf, nfKey, nfPath);
  eqVerify(r1, newNfRoot);
  const body = vm.finishWithTrue(true);
  const defs = defineFn(MERKLE_WALK_KEY_BODY, WALK_FN_INDEX);
  const asm = `${defs}\n${body}`;
  return { asm, compiled: compileAsm(asm) };
}

export function nfKernelUnlocking(nfPath: Uint8Array): { unlock: Uint8Array; redeem: Uint8Array } {
  if (nfPath.length !== 4096) throw new Error("nfPath length");
  const { compiled } = buildNfKernelAsm();
  return { unlock: new Uint8Array([...pushDataRaw(nfPath), ...pushDataRaw(compiled)]), redeem: compiled };
}

void NF_PATH_INPUT;
