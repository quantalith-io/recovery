// Adapted for this edition. Public fixtures and public key encoding only. Signing and key generation omitted.
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// FILE: js/mldsa65.js
// Description: ML-DSA-65 (FIPS 204, security category 3) signer for the
// ZKNOX_dilithium65 verifier: key generation and signing through
// @noble/post-quantum, and the expansion of a FIPS 204 public key into the
// on-chain form the verifier reads from the calldata of every verification:
//
//     aHat[i][j] = ExpandA(rho)[i][j]  (NTT domain, as produced by RejNTTPoly)
//     t1[i]      = NTT(t1_i * 2^13)    (NTT domain)
//     tr         = SHAKE256(pk, 64)
//   each polynomial is 32 words of eight 32-bit fields (coefficient 8m + f in
//   field f of word m) behind a length word of 32. The key is one flat run of
//   38,112 bytes: polynomial f < 30 is aHat[f / 5][f % 5], f >= 30 is
//   t1[f - 30], then a length word of 64 and tr (encodePublicKey65).
//   ZKNOX_dilithium65.setKey(key) checks the length and returns it unchanged:
//   it is the `pk` argument of verify, nothing is stored on chain.
//
// The signature handed to the verifier is the plain 3309-byte FIPS 204
// encoding c~ (48) || z (3200) || h (61), exactly as returned by noble.


import { shake256 } from '@noble/hashes/sha3.js';
import { bytesToHex as libraryHex } from 'viem';
const ethers = {hexlify: libraryHex}; // Encoding adapter only; upstream algorithm unchanged.
import { ntt, polyShiftD } from './vendor/zknox/js/ntt_mldsa.js';
import { recoverAhat, compact_module_256 } from './vendor/zknox/js/utils_mldsa.js';

export const PARAMS = {
  name: 'ML-DSA-65',
  K: 6,
  L: 5,
  ETA: 4,
  TAU: 49,
  BETA: 196,
  GAMMA1: 1 << 19,
  GAMMA2: (8380417 - 1) / 32,
  OMEGA: 55,
  LAMBDA: 192,
  CTILDE_BYTES: 48,
  PK_BYTES: 1952,
  SK_BYTES: 4032,
  SIG_BYTES: 3309,
};

const RHO_BYTES = 32;
const T1_POLY_BYTES = 320; // 256 coefficients of 10 bits

export function hexToBytes(hex) {
  if (hex.startsWith('0x')) hex = hex.slice(2);
  if (hex.length % 2) throw new Error('odd hex length');
  return Uint8Array.from(hex.match(/.{2}/g) ?? [], (b) => parseInt(b, 16));
}

export function bytesToHex(bytes) {
  return '0x' + Buffer.from(bytes).toString('hex');
}

/** Key generation. `seed` is an optional 32-byte xi (FIPS 204 Alg. 1); random if omitted. */
function polyDecode10Bits(bytes) {
  const poly = new Int32Array(256);
  let r = 0n;
  for (let i = 0; i < bytes.length; i++) r |= BigInt(bytes[i]) << BigInt(8 * i);
  const mask = (1n << 10n) - 1n;
  for (let i = 0; i < 256; i++) poly[i] = Number((r >> BigInt(i * 10)) & mask);
  return poly;
}

/**
 * pkDecode (FIPS 204 Alg. 23) for ML-DSA-65 plus tr = SHAKE256(pk, 64).
 * @param {Uint8Array} publicKey 1952 bytes
 * @returns {rho, t1, tr}
 */
export function decodePublicKey65(publicKey) {
  const { K } = PARAMS;
  if (publicKey.length !== RHO_BYTES + K * T1_POLY_BYTES) {
    throw new Error(`Invalid ML-DSA-65 publicKey length ${publicKey.length}, expected ${PARAMS.PK_BYTES}`);
  }
  const rho = publicKey.slice(0, RHO_BYTES);
  const t1 = [];
  for (let i = 0; i < K; i++) {
    const offset = RHO_BYTES + i * T1_POLY_BYTES;
    t1.push(polyDecode10Bits(publicKey.slice(offset, offset + T1_POLY_BYTES)));
  }
  const tr = shake256(new Uint8Array(publicKey), { dkLen: 64 });
  return { rho, t1, tr };
}

/**
 * Expansion of a FIPS 204 public key into the on-chain form.
 * @returns { aHat: bigint[6][5][32], t1Hat: bigint[6][32], tr: Uint8Array(64) }
 */
export function expandPublicKey65(publicKey) {
  const { K, L } = PARAMS;
  const { rho, t1, tr } = decodePublicKey65(publicKey);
  const A = recoverAhat(rho, K, L); // ExpandA: A_hat[i][j] = RejNTTPoly(rho || j || i)
  const aHat = compact_module_256(A, 32);
  const t1Ntt = t1.map((p) => Array.from(ntt(polyShiftD(p)))); // NTT(t1 * 2^d)
  const t1Hat = compact_module_256([t1Ntt], 32)[0];
  return { aHat, t1Hat, tr };
}

/** Flat key layout read by readPubKeyCalldata65 (ZKNOX_dilithium65_core_packed.sol). */
export const POLY_BYTES65 = 1056; // [32][32 words], used in place as a uint256[32]
export const KEY_POLYS65 = 36; // 30 of A plus 6 of t1
export const KEY_BYTES65 = KEY_POLYS65 * POLY_BYTES65 + 96; // 38,112, tr included

const word = (v) => BigInt(v).toString(16).padStart(64, '0');

/** One polynomial as the verifier reads it: a length word of 32, then its 32 words. */
function encodePoly65(poly) {
  if (poly.length !== 32) throw new Error(`a polynomial is 32 words, got ${poly.length}`);
  return word(32) + poly.map(word).join('');
}

/**
 * The 36 polynomials of the expanded key in reading order: flat index f < 30 is
 * aHat[f / 5][f % 5], f >= 30 is t1[f - 30].
 */
export function flattenKeyPolys65(expanded) {
  const { aHat, t1Hat } = expanded;
  if (aHat.length !== 6 || t1Hat.length !== 6) throw new Error('ML-DSA-65 expands to 6 rows of A and 6 t1 polynomials');
  return [...aHat.flat(), ...t1Hat];
}

/**
 * The expanded public key as the verifier takes it: the 36 polynomials in
 * reading order, then tr. Nothing is deployed on chain; this is the `pk`
 * argument of every verification.
 * @returns hex string of KEY_BYTES65 bytes
 */
export function encodePublicKey65(expanded) {
  const polys = flattenKeyPolys65(expanded);
  if (polys.length !== KEY_POLYS65) throw new Error(`expected 36 polynomials, got ${polys.length}`);
  if (expanded.tr.length !== 64) throw new Error('tr must be 64 bytes');
  const body = polys.map(encodePoly65).join('') + word(64) + ethers.hexlify(expanded.tr).slice(2);
  if (body.length / 2 !== KEY_BYTES65) throw new Error(`key is ${body.length / 2} bytes, expected ${KEY_BYTES65}`);
  return '0x' + body;
}

/** publicKey (1952 bytes) -> the verifier's `pk` argument, in one call. */
export function publicKeyToBlob65(publicKey) {
  return encodePublicKey65(expandPublicKey65(publicKey));
}
