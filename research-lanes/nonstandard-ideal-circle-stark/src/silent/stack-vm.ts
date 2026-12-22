/**
 * Consuming stack-machine helper for generated Script kernels.
 * Tracks the exact runtime stack so operands can be duplicated, rolled, consumed
 * and dropped without accumulating dead temporaries.
 */
let vmSeq = 0;
export class StackVm {
  asm: string[] = [];
  stack: string[] = [];
  private n = 0;
  private prefix = `$v${vmSeq++}_`;

  entry(): string {
    return `${this.prefix}${this.n++}`;
  }
  emit(code: string): void {
    this.asm.push(code);
  }
  pushRaw(code: string, nout = 1): string[] {
    this.asm.push(code);
    const out: string[] = [];
    for (let i = 0; i < nout; i += 1) {
      const e = this.entry();
      this.stack.push(e);
      out.push(e);
    }
    return out;
  }
  depthOf(name: string): number {
    const idx = this.stack.lastIndexOf(name);
    if (idx < 0) throw new Error(`stack-vm missing ${name}`);
    return this.stack.length - 1 - idx;
  }
  pick(name: string): string {
    const idx = this.stack.lastIndexOf(name);
    if (idx < 0) throw new Error(`stack-vm pick missing ${name}`);
    const depth = this.stack.length - 1 - idx;
    if (depth === 0) this.asm.push("OP_DUP");
    else this.asm.push(`<${depth}> OP_PICK`);
    const e = this.entry();
    this.stack.push(e);
    return e;
  }
  dupTop(): string {
    this.asm.push("OP_DUP");
    const e = this.entry();
    this.stack.push(e);
    return e;
  }
  moveToTop(name: string): void {
    const idx = this.stack.lastIndexOf(name);
    if (idx < 0) throw new Error(`stack-vm roll missing ${name}`);
    const depth = this.stack.length - 1 - idx;
    if (depth === 0) return;
    this.asm.push(`<${depth}> OP_ROLL`);
    this.stack.splice(idx, 1);
    this.stack.push(name);
  }
  /** Consume top n entries and push nout results of asm snippet. */
  op(code: string, nIn: number, nOut: number): string[] {
    if (this.stack.length < nIn) throw new Error(`stack-vm op ${code} underflow`);
    for (let i = 0; i < nIn; i += 1) this.stack.pop();
    this.asm.push(code);
    const out: string[] = [];
    for (let i = 0; i < nOut; i += 1) {
      const e = this.entry();
      this.stack.push(e);
      out.push(e);
    }
    return out;
  }
  callArgs(args: string[], fnIndex: number): string {
    const resolved = this.resolveArgs(args, "callArgs");
    for (const a of resolved) this.moveToTop(a);
    return this.op(`<${fnIndex}> OP_INVOKE`, resolved.length, 1)[0]!;
  }
  opArgs(args: string[], code: string, nout = 1): string[] {
    const resolved = this.resolveArgs(args, "opArgs");
    for (const a of resolved) this.moveToTop(a);
    return this.op(code, resolved.length, nout);
  }
  private resolveArgs(args: string[], who: string): string[] {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const a of args) {
      if (!this.stack.includes(a)) throw new Error(`stack-vm ${who} missing ${a}`);
      if (seen.has(a)) out.push(this.pick(a));
      else { seen.add(a); out.push(a); }
    }
    return out;
  }
  dropName(name: string): void {
    this.moveToTop(name);
    this.op("OP_DROP", 1, 0);
  }
  dropAllExcept(keep: Set<string>): void {
    // Drop from top down so depths stay small.
    for (;;) {
      let victim = -1;
      for (let i = this.stack.length - 1; i >= 0; i -= 1) {
        if (!keep.has(this.stack[i]!)) {
          victim = i;
          break;
        }
      }
      if (victim < 0) break;
      const name = this.stack[victim]!;
      this.dropName(name);
    }
  }
  finishWithTrue(dropAll = true): string {
    if (dropAll) {
      this.asm.push(`OP_BEGIN
  OP_DEPTH
  OP_IF
    OP_DROP OP_0
  OP_ELSE
    OP_1
  OP_ENDIF
OP_UNTIL`);
    }
    this.stack = [];
    this.asm.push("OP_1");
    return this.asm.join("\n");
  }
}
