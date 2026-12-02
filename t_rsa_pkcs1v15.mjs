// RSA PKCS#1 v1.5 verification, from scratch, gated by OpenSSL as an oracle
// and by hostile inputs that must be rejected.
//
// Ground truths:
//   * the EMSA-PKCS1-v1_5 layout is rebuilt byte for byte and compares equal to
//     what OpenSSL accepted (so a padding bug cannot hide behind a verify that
//     simply says true);
//   * every OpenSSL signature verifies under this implementation for all three
//     hash functions and two key sizes.
//
// Hostile inputs (each must return false, never throw):
//   bit flips in the signature, truncated/oversized signatures, s = 0, s = 1,
//   s = n-1, s = n, the wrong message, the wrong key, the wrong exponent, and a
//   signature made under one hash presented to another.
import { generateKeyPairSync, sign as nodeSign, verify as nodeVerify, createHash } from 'node:crypto';
import { verifyDigestInfo, encodeEm, DIGEST_INFO, rsaPublicOp, _internals } from './rsa-pkcs1-v15-verify.mjs';

let pass = 0, fail = 0;
function check(label, cond, detail = '') {
  if (cond) { pass++; } else { fail++; console.log(`FAIL ${label}${detail ? ' :: ' + detail : ''}`); }
}

// Full test body follows source.
