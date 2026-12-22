/** Peephole stack-op replacements on CashAssembly source (before compile). */
export function peepholeAsm(asm: string): string {
  return asm
    .replace(/(?:<0>|OP_0)\s+OP_PICK\b/g, "OP_DUP")
    .replace(/(?:<1>|OP_1)\s+OP_PICK\b/g, "OP_OVER")
    .replace(/(?:<1>|OP_1)\s+OP_ROLL\b/g, "OP_SWAP")
    .replace(/(?:<2>|OP_2)\s+OP_ROLL\b/g, "OP_ROT");
}

const kernels = new Map<string, Uint8Array>();

/** Kernel programs are constants per key, and some take many seconds to compile. */
export function cachedKernel(key: string, compile: () => Uint8Array): Uint8Array {
  let bin = kernels.get(key);
  if (!bin) kernels.set(key, (bin = compile()));
  return new Uint8Array(bin);
}
