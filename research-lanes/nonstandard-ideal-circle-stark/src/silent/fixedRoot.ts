/** Fixed protocol-root: Merkle root of the 55 static fixed tables on the N=2^18 LDE domain. */
import { hexToBytes } from "../pool/bytes.ts";

export const SILENT_FIXED_ROOT_HEX =
  "97ca9b1afa0a9b3f5670ad102861d7eb06612b2b02ecdca5c9c6da8ca4b6c6c5";
export const SILENT_FIXED_ROOT = hexToBytes(SILENT_FIXED_ROOT_HEX);
