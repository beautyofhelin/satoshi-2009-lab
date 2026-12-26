// Block rewards and difficulty retargeting, following main.cpp of Bitcoin 0.1.0.

export const COIN = 100000000n;
export const HALVING_INTERVAL = 210000;
export const TARGET_TIMESPAN = 14 * 24 * 60 * 60; // two weeks
export const TARGET_SPACING = 10 * 60;
export const INTERVAL = TARGET_TIMESPAN / TARGET_SPACING; // 2016
export const POW_LIMIT_BITS = 0x1d00ffff;

// GetBlockValue: nSubsidy = 50 * COIN; nSubsidy >>= (height / 210000);
// height is the height of the block being paid (see the note in the lab about nBestHeight).
export function subsidyAt(height) {
  const h = Math.max(0, Math.floor(height));
  const halvings = Math.floor(h / HALVING_INTERVAL);
  if (halvings >= 64) return 0n;
  return (50n * COIN) >> BigInt(halvings);
}

export function eraOf(height) {
  return Math.floor(Math.max(0, height) / HALVING_INTERVAL);
}

// Sum of all subsidies from block 0 up to and including upToHeight.
export function supplyThrough(upToHeight) {
  let total = 0n;
  const last = Math.floor(upToHeight);
  for (let era = 0; era * HALVING_INTERVAL <= last; era++) {
    const from = era * HALVING_INTERVAL;
    const to = Math.min(last, from + HALVING_INTERVAL - 1);
    total += BigInt(to - from + 1) * subsidyAt(from);
    if (subsidyAt(from) === 0n) break;
  }
  return total;
}

export function totalSupply() {
  let total = 0n;
  for (let era = 0; era < 64; era++) {
    const s = (50n * COIN) >> BigInt(era);
    if (s === 0n) break;
    total += BigInt(HALVING_INTERVAL) * s;
  }
  return total;
}

export function formatBtc(sat) {
  const neg = sat < 0n;
  if (neg) sat = -sat;
  const whole = sat / COIN;
  const frac = (sat % COIN).toString().padStart(8, '0');
  return (neg ? '-' : '') + whole.toLocaleString('en-US') + '.' + frac;
}

// ---------- compact bits ----------

export function bitsToTarget(bits) {
  const size = bits >>> 24;
  const word = BigInt(bits & 0x007fffff);
  let target = size <= 3 ? word >> BigInt(8 * (3 - size)) : word << BigInt(8 * (size - 3));
  if (bits & 0x00800000) target = -target;
  return target;
}

// CBigNum::GetCompact, including the extra 0x00 byte when the top bit is set.
export function targetToBits(target) {
  if (target <= 0n) return 0;
  let hex = target.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  let bytes = [];
  for (let i = 0; i < hex.length; i += 2) bytes.push(parseInt(hex.slice(i, i + 2), 16));
  if (bytes[0] & 0x80) bytes = [0, ...bytes];
  const size = bytes.length;
  let compact = size << 24;
  if (size >= 1) compact |= bytes[0] << 16;
  if (size >= 2) compact |= bytes[1] << 8;
  if (size >= 3) compact |= bytes[2];
  return compact >>> 0;
}

export const targetHex = (t) => t.toString(16).padStart(64, '0');

// GetNextWorkRequired for the block after a retarget block.
// actualTimespan = nTime of the last block of the period - nTime of the block the loop reaches.
// In 0.1.0 the loop steps back nInterval - 1 = 2015 blocks.
export function retarget({ bits, actualTimespan, blocksBack = INTERVAL - 1 }) {
  const targetSpan = TARGET_SPACING * blocksBack; // the span the code treats as "two weeks"
  let measured = Math.floor(actualTimespan);
  const beforeClamp = measured;
  let clamp = 'none';
  if (measured < TARGET_TIMESPAN / 4) { measured = TARGET_TIMESPAN / 4; clamp = 'low'; }
  if (measured > TARGET_TIMESPAN * 4) { measured = TARGET_TIMESPAN * 4; clamp = 'high'; }
  const oldTarget = bitsToTarget(bits);
  let next = (oldTarget * BigInt(measured)) / BigInt(TARGET_TIMESPAN);
  const limit = bitsToTarget(POW_LIMIT_BITS);
  let capped = false;
  if (next > limit) { next = limit; capped = true; }
  const newBits = targetToBits(next);
  return {
    bits, oldTarget, beforeClamp, measured, clamp, capped,
    newBits, newTarget: bitsToTarget(newBits),
    ratio: measured / TARGET_TIMESPAN,
    blocksBack,
  };
}

// Does the next block start a new difficulty period? (pindexLast->nHeight + 1) % 2016 == 0
export function isRetargetBoundary(lastHeight) {
  return (lastHeight + 1) % INTERVAL === 0;
}
