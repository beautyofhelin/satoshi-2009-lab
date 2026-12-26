// The Genesis block as Bitcoin 0.1.0 builds it in main.cpp (LoadBlockIndex),
// plus the double-SHA-256 proof of work check from CBlock::CheckBlock.

import { hash256, toHex, fromHex, reversed, concatBytes, utf8 } from './sha256.js';

export const GENESIS = {
  version: 1,
  time: 1231006505,
  bits: 0x1d00ffff,
  nonce: 2083236893,
  headline: 'The Times 03/Jan/2009 Chancellor on brink of second bailout for banks',
  // Printed in main.cpp as a CBigNum hex value; the bytes are written little-endian.
  pubKeyBigNumHex: '5F1DF16B2B704C8A578D0BBAF74D385CDE12C11EE50455F3C438EF4C3FBCF649B6DE611FEAE06279A60939E028A8D65C10B73071A6F16719274855FEB0FD8A6704',
  value: 5000000000n,
  hash: '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f',
  merkleRoot: '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b',
};

// Demo target for the toy miner: the hash must start with four zero hex digits.
export const DEMO_ZEROS = 4;

function u32le(n) {
  const v = Number(n) >>> 0;
  return new Uint8Array([v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255]);
}

function u64le(n) {
  const out = new Uint8Array(8);
  let v = BigInt(n);
  for (let i = 0; i < 8; i++) { out[i] = Number(v & 255n); v >>= 8n; }
  return out;
}

function compactSize(n) {
  if (n < 253) return new Uint8Array([n]);
  if (n <= 0xffff) return new Uint8Array([253, n & 255, n >> 8]);
  return concatBytes([new Uint8Array([254]), u32le(n)]);
}

// Push of a byte string, as CScript::operator<< writes it.
function pushData(data) {
  if (data.length < 76) return concatBytes([new Uint8Array([data.length]), data]);
  if (data.length <= 0xff) return concatBytes([new Uint8Array([76, data.length]), data]);
  throw new Error('headline too long for this lab');
}

// CScript::push_int64 for values outside -1..16: length byte, then little-endian CBigNum bytes.
function pushInt(n) {
  let v = BigInt(n);
  const bytes = [];
  while (v > 0n) { bytes.push(Number(v & 255n)); v >>= 8n; }
  if (bytes.length && (bytes[bytes.length - 1] & 0x80)) bytes.push(0);
  return concatBytes([new Uint8Array([bytes.length]), new Uint8Array(bytes)]);
}

export function genesisPubKey() {
  return reversed(fromHex(GENESIS.pubKeyBigNumHex));
}

// scriptSig of the Genesis coinbase: 486604799 (the nBits value), 4, and the headline.
export function coinbaseScriptSig(headline = GENESIS.headline) {
  return concatBytes([pushInt(486604799), pushInt(4), pushData(utf8(headline))]);
}

export function coinbaseScriptPubKey() {
  return concatBytes([pushData(genesisPubKey()), new Uint8Array([0xac])]);
}

export function buildCoinbaseTx(headline = GENESIS.headline) {
  const scriptSig = coinbaseScriptSig(headline);
  const scriptPubKey = coinbaseScriptPubKey();
  return concatBytes([
    u32le(1),
    new Uint8Array([1]),
    new Uint8Array(32),
    new Uint8Array([0xff, 0xff, 0xff, 0xff]),
    compactSize(scriptSig.length),
    scriptSig,
    new Uint8Array([0xff, 0xff, 0xff, 0xff]),
    new Uint8Array([1]),
    u64le(GENESIS.value),
    compactSize(scriptPubKey.length),
    scriptPubKey,
    u32le(0),
  ]);
}

export function buildHeader({ merkleRoot, nonce = GENESIS.nonce, time = GENESIS.time, bits = GENESIS.bits, version = GENESIS.version }) {
  return concatBytes([
    u32le(version),
    new Uint8Array(32),
    merkleRoot,
    u32le(time),
    u32le(bits),
    u32le(nonce),
  ]);
}

// Compact nBits to a 256-bit target, as CBigNum::SetCompact does.
export function bitsToTarget(bits) {
  const size = bits >>> 24;
  const word = BigInt(bits & 0x007fffff);
  let target = size <= 3 ? word >> BigInt(8 * (3 - size)) : word << BigInt(8 * (size - 3));
  if (bits & 0x00800000) target = -target;
  return target;
}

export function targetHex(target) {
  return target.toString(16).padStart(64, '0');
}

export function hashToBigInt(hashBytes) {
  return BigInt('0x' + toHex(reversed(hashBytes)));
}

export function leadingZeroHexDigits(displayHash) {
  let n = 0;
  while (n < displayHash.length && displayHash[n] === '0') n++;
  return n;
}

// Build the Genesis block with a chosen headline and nonce, and hash it.
export function evaluateGenesis({ headline = GENESIS.headline, nonce = GENESIS.nonce } = {}) {
  const tx = buildCoinbaseTx(headline);
  const txid = hash256(tx);
  const header = buildHeader({ merkleRoot: txid, nonce });
  const digest = hash256(header);
  const hash = toHex(reversed(digest));
  const target = bitsToTarget(GENESIS.bits);
  const meetsTarget = hashToBigInt(digest) <= target;
  return {
    headline,
    nonce: Number(nonce) >>> 0,
    tx,
    txid,
    merkleRoot: toHex(reversed(txid)),
    header,
    digest,
    hash,
    target,
    meetsTarget,
    isGenesisHash: hash === GENESIS.hash,
    leadingZeros: leadingZeroHexDigits(hash),
  };
}

// Try nonces from startNonce upward until the hash starts with the given number of zero hex digits.
// Returns the winner and how many hashes were tried.
export function mineDemo({ headline = GENESIS.headline, startNonce = 0, zeros = DEMO_ZEROS, maxTries = 5000000 } = {}) {
  const tx = buildCoinbaseTx(headline);
  const txid = hash256(tx);
  const header = buildHeader({ merkleRoot: txid, nonce: 0 });
  let nonce = Number(startNonce) >>> 0;
  for (let tries = 1; tries <= maxTries; tries++) {
    header[76] = nonce & 255;
    header[77] = (nonce >>> 8) & 255;
    header[78] = (nonce >>> 16) & 255;
    header[79] = (nonce >>> 24) & 255;
    const hash = toHex(reversed(hash256(header)));
    let ok = true;
    for (let i = 0; i < zeros; i++) if (hash[i] !== '0') { ok = false; break; }
    if (ok) return { found: true, nonce, tries, hash, header: header.slice() };
    nonce = (nonce + 1) >>> 0;
  }
  return { found: false, nonce, tries: maxTries };
}
