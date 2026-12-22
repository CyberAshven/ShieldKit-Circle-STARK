/** Shared unlocking/carrier slicing helpers for silent-spend Script kernels. */

export function pushHeaderLen(n: number): number {
  return n <= 75 ? 1 : n <= 255 ? 2 : 3;
}

/** Slice the data payload out of a carrier unlocking `push(data) || push(redeem)`. */
export function carrierDataOps(dataLen: number): string {
  const hl = pushHeaderLen(dataLen);
  const body = hl + dataLen;
  return `<${body}> OP_SPLIT OP_DROP <${hl}> OP_SPLIT OP_NIP`;
}

export const QUERY_RECORD_BYTES = 4040;
export const QUERY_FRI_OFF = 2504;
export const QUERY_FRI_LEN = 1536;
export const QUERY_TRACE_ROW_OFF = 4;
export const QUERY_TRACE_ROW_LEN = 488;
export const QUERY_TRACE_PATH_LEN = 576;
export const QUERY_FIXED_ROW_LEN = 220;
export const QUERY_FIXED_PATH_LEN = 576;
export const QUERY_QUOT_ROW_LEN = 64;
export const QUERY_QUOT_PATH_LEN = 576;
