/** Silent-spend proof object (in-memory; byte encoding lands with the Script verifier). */
import type { K4 } from "./fastfield.ts";

export type SilentCosetOpening = {
  values: K4[];
  path: Uint8Array[];
};

export type SilentQueryProof = {
  index: number;
  traceRow: Uint8Array;
  tracePath: Uint8Array[];
  fixedRow: Uint8Array;
  fixedPath: Uint8Array[];
  quotientRow: Uint8Array;
  quotientPath: Uint8Array[];
  cosets: [SilentCosetOpening, SilentCosetOpening, SilentCosetOpening];
};

export type SilentProof = {
  traceRoot: Uint8Array;
  quotientRoot: Uint8Array;
  friRoots: Uint8Array[];
  finalCoeffs: K4[];
  grindNonce: number;
  /** Sample claims in silentClaimSpecs() order. */
  claims: K4[];
  /** qt_0(z)..qt_3(z). */
  qtSamples: K4[];
  queries: SilentQueryProof[];
};
