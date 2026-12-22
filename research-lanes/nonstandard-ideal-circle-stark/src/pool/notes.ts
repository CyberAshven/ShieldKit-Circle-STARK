import { secp256k1, validateSecp256k1PrivateKey } from "@bitauth/libauth";
import { concatBytes, eq32, sha256, ZERO32 } from "./bytes.ts";
import { commitAmount } from "../amounts/hash-commit.ts";
import {
  defaultInternalHash,
  type InternalHash,
} from "../backends/circle/internal-hash.ts";

export const MERKLE_DEPTH = 16;

/** Empty incremental-Merkle root (hash^depth of 32 zero bytes). */
export function emptyMerkleRoot(
  depth = MERKLE_DEPTH,
  hash: InternalHash = defaultInternalHash(),
): Uint8Array {
  let z = new Uint8Array(ZERO32);
  for (let i = 0; i < depth; i += 1) z = hash.digest(concatBytes(z, z));
  return z;
}

export type Note = {
  amountSats: bigint;
  rho: Uint8Array;
  ownerSecret: Uint8Array;
};

/** Compressed public key of the note owner. The secret itself never goes on chain. */
export function ownerPublicKey(ownerSecret: Uint8Array): Uint8Array {
  const pk = secp256k1.derivePublicKeyCompressed(ownerSecret);
  if (typeof pk === "string") throw new Error(`owner secret: ${pk}`);
  return pk;
}

/** The 32 bytes a leaf and a nullifier commit to: SHA256(owner public key). Matches OP_SHA256. */
export function ownerTag(ownerSecret: Uint8Array): Uint8Array {
  return sha256(ownerPublicKey(ownerSecret));
}

/** Leaf hides the amount: H(hashCommit(v, rho) || rho || ownerTag). */
export function commitNote(note: Note, hash: InternalHash = defaultInternalHash()): Uint8Array {
  const c = commitAmount(note.amountSats, note.rho, hash);
  return hash.digest(concatBytes(c, note.rho, ownerTag(note.ownerSecret)));
}

export function validOwnerSecret(ownerSecret: Uint8Array): boolean {
  return ownerSecret.length === 32 && validateSecp256k1PrivateKey(ownerSecret);
}

/** For verifiers: an unusable owner key in a proof is a mismatch, not an exception. */
export function opensLeaf(leaf: Uint8Array, note: Note, hash: InternalHash = defaultInternalHash()): boolean {
  return validOwnerSecret(note.ownerSecret) && eq32(leaf, commitNote(note, hash));
}

export function nullifierOf(
  note: Note,
  poolInstanceId: Uint8Array,
  hash: InternalHash = defaultInternalHash(),
): Uint8Array {
  return hash.digest(concatBytes(poolInstanceId, ownerTag(note.ownerSecret), note.rho));
}

/** Change notes must not reuse rho — same rho ⇒ same nullifier ⇒ second spend dies. */
export function freshRho(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

export class IncrementalMerkle {
  readonly depth: number;
  readonly hash: InternalHash;
  leaves: Uint8Array[] = [];
  readonly zeros: Uint8Array[];

  constructor(depth = MERKLE_DEPTH, hash: InternalHash = defaultInternalHash()) {
    this.depth = depth;
    this.hash = hash;
    this.zeros = [new Uint8Array(ZERO32)];
    for (let i = 0; i < depth; i += 1) {
      const z = this.zeros[i]!;
      this.zeros.push(this.pairHash(z, z));
    }
  }

  private pairHash(left: Uint8Array, right: Uint8Array): Uint8Array {
    return this.hash.digest(concatBytes(left, right));
  }

  get root(): Uint8Array {
    if (this.leaves.length === 0) return this.zeros[this.depth]!;
    let layer = [...this.leaves];
    for (let d = 0; d < this.depth; d += 1) {
      const z = this.zeros[d]!;
      if (layer.length % 2 === 1) layer = [...layer, z];
      const next: Uint8Array[] = [];
      for (let i = 0; i < layer.length; i += 2) {
        next.push(this.pairHash(layer[i]!, layer[i + 1]!));
      }
      layer = next;
    }
    return layer[0]!;
  }

  append(leaf: Uint8Array): { index: number; path: Uint8Array[]; root: Uint8Array } {
    const index = this.leaves.length;
    if (index >= 2 ** this.depth) throw new Error("tree full");
    const path = this.authPath(index);
    this.leaves.push(leaf);
    return { index, path, root: this.root };
  }

  /** Spend: overwrite the leaf with zeros so the same note cannot be walked again. */
  clear(index: number): Uint8Array {
    if (index < 0 || index >= this.leaves.length) throw new Error("no leaf to clear");
    this.leaves[index] = new Uint8Array(ZERO32);
    return this.root;
  }

  authPath(index: number): Uint8Array[] {
    const path: Uint8Array[] = [];
    let i = index;
    let layer = [...this.leaves];
    for (let d = 0; d < this.depth; d += 1) {
      const z = this.zeros[d]!;
      if (layer.length % 2 === 1) layer = [...layer, z];
      path.push(layer[i ^ 1] ?? z);
      const next: Uint8Array[] = [];
      for (let j = 0; j < Math.max(layer.length, 2); j += 2) {
        next.push(this.pairHash(layer[j] ?? z, layer[j + 1] ?? z));
      }
      layer = next;
      i >>= 1;
    }
    return path;
  }

  static rootFrom(
    leaf: Uint8Array,
    index: number,
    path: Uint8Array[],
    hash: InternalHash = defaultInternalHash(),
  ): Uint8Array {
    let acc = leaf;
    let i = index;
    for (const sib of path) {
      acc = i % 2 === 0 ? hash.digest(concatBytes(acc, sib)) : hash.digest(concatBytes(sib, acc));
      i >>= 1;
    }
    return acc;
  }

  static verify(
    leaf: Uint8Array,
    index: number,
    path: Uint8Array[],
    root: Uint8Array,
    hash: InternalHash = defaultInternalHash(),
  ): boolean {
    const acc = IncrementalMerkle.rootFrom(leaf, index, path, hash);
    return acc.length === root.length && acc.every((b, k) => b === root[k]);
  }
}

export class NullifierSet {
  readonly hash: InternalHash;
  items: Uint8Array[] = [];

  constructor(hash: InternalHash = defaultInternalHash()) {
    this.hash = hash;
  }

  get root(): Uint8Array {
    let acc = new Uint8Array(ZERO32);
    for (const n of this.items) acc = this.hash.digest(concatBytes(acc, n));
    return acc;
  }

  add(nullifier: Uint8Array): Uint8Array {
    const key = Buffer.from(nullifier).toString("hex");
    if (this.items.some((x) => Buffer.from(x).toString("hex") === key)) {
      throw new Error("nullifier already used");
    }
    this.items.push(nullifier);
    return this.root;
  }
}

/** Matches OP_BIN2NUM on a 0x00-extended 32-byte push: little-endian, unsigned. */
export function cmpUnsignedLe(a: Uint8Array, b: Uint8Array): number {
  for (let i = a.length - 1; i >= 0; i -= 1) {
    if (a[i]! !== b[i]!) return a[i]! < b[i]! ? -1 : 1;
  }
  return 0;
}
