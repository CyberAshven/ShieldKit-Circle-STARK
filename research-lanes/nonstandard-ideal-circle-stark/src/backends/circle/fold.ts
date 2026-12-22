import { add, inv, mul, sub, type M31El } from "./m31.ts";
import {
  liftM31,
  qm31,
  qmAdd,
  qmMul,
  qmMulM31,
  qmSub,
  type QM31El,
} from "./qm31.ts";
import { negatePoint, projectPi, type CirclePoint } from "./group.ts";

/**
 * Legacy base-field fold kept for the isolate/domain-projection checks.
 * The production FRI fold is `foldPairSecure` (layer 0) + `foldPairQm31`
 * (later layers), which implement standard FRI on the ordinary polynomial
 * P(z) = z^33 f(z) over the circle group mu_N (see foldPairSecure/foldPairQm31).
 */
export function foldPair(
  p: CirclePoint,
  fAtP: M31El,
  fAtConj: M31El,
  lambda: M31El,
): { domain: CirclePoint; value: M31El } {
  const twoInv = inv(2n);
  const even = mul(add(fAtP, fAtConj), twoInv);
  const odd = mul(sub(fAtP, fAtConj), twoInv);
  const denom = p.x !== 0n ? p.x : p.y;
  if (denom === 0n) throw new Error("cannot fold at origin");
  return {
    domain: projectPi(p),
    value: add(even, mul(lambda, mul(odd, inv(denom)))),
  };
}

export function conjugate(p: CirclePoint): CirclePoint {
  return negatePoint(p);
}

/**
 * Layer-0 fold (e = 63 odd). The masked trace/quotient code on the standard
 * circle domain has Laurent support within [-62, 62]; after multiplying by
 * z^63 it is an ordinary polynomial of degree <= 125. Standard FRI on
 * P(z) = z^63 f(z)
 * pairs z and -z and folds
 *
 *   P'(w) = P_even(w) + lambda * P_odd(w),   w = z^2.
 *
 * Translating back gives (with fP = f(z), fM = f(-z), Q = 2P = z^2):
 *
 *   even = (fP + fM) / 2
 *   h    = ((fP - fM) / 2) * z^{-1}
 *   f'(Q) = lambda * even + Q * h
 *
 * z^{-1} = x - i y is a CM31 element; Q is a CM31 element. Both are lifted
 * into QM31.
 */
export function foldPairSecure(
  p: CirclePoint,
  fAtP: M31El,
  fAtMinusP: M31El,
  lambda: QM31El,
): { domain: CirclePoint; value: QM31El } {
  const twoInv = inv(2n);
  const even = mul(add(fAtP, fAtMinusP), twoInv);
  const odd = mul(sub(fAtP, fAtMinusP), twoInv);
  const zinv = qm31(p.x, negatePoint(p).y, 0n, 0n);
  const h = qmMul(liftM31(odd), zinv);
  const q = projectPi(p);
  const w = qm31(q.x, q.y, 0n, 0n);
  return {
    domain: q,
    value: qmAdd(qmMul(lambda, liftM31(even)), qmMul(w, h)),
  };
}

/**
 * Later-layer fold. `oddShift` selects the formula for the layer's Laurent
 * shift e (e = 31, 15, 7, 3, 1, 0 for layers 1..6; odd for layers 1..5):
 *
 *   e odd : f'(w) = lambda * even + w * h
 *   e even: f'(w) = even + lambda * h
 *
 * where even = (fP + f(-P))/2, h = ((fP - f(-P))/2) * z^{-1}, w = z^2.
 * This is exactly standard FRI on P_r(z) = z^e f_r(z) and halves the
 * ordinary degree bound at every layer.
 */
export function foldPairQm31(
  p: CirclePoint,
  fAtP: QM31El,
  fAtMinusP: QM31El,
  lambda: QM31El,
  oddShift = false,
): { domain: CirclePoint; value: QM31El } {
  const twoInv = inv(2n);
  const even = qmMulM31(qmAdd(fAtP, fAtMinusP), twoInv);
  const odd = qmMulM31(qmSub(fAtP, fAtMinusP), twoInv);
  const zinv = qm31(p.x, negatePoint(p).y, 0n, 0n);
  const h = qmMul(odd, zinv);
  const q = projectPi(p);
  if (oddShift) {
    const w = qm31(q.x, q.y, 0n, 0n);
    return {
      domain: q,
      value: qmAdd(qmMul(lambda, even), qmMul(w, h)),
    };
  }
  return {
    domain: q,
    value: qmAdd(even, qmMul(lambda, h)),
  };
}
