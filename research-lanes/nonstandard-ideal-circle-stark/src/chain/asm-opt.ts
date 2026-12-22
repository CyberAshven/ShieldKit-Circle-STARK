/** Peephole stack-op replacements on CashAssembly source (before compile). */
export function peepholeAsm(asm: string): string {
  return asm
    .replace(/(?:<0>|OP_0)\s+OP_PICK\b/g, "OP_DUP")
    .replace(/(?:<1>|OP_1)\s+OP_PICK\b/g, "OP_OVER")
    .replace(/(?:<1>|OP_1)\s+OP_ROLL\b/g, "OP_SWAP")
    .replace(/(?:<2>|OP_2)\s+OP_ROLL\b/g, "OP_ROT");
}
