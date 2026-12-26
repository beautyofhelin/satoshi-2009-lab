// Real bytes from the Bitcoin network, used by the byte X-ray and the block 170 lab.
// Genesis block: 285 bytes. Block 170: 490 bytes, holding the coinbase and the
// transaction f4184fc5...9e16.

import { hash256, toHex, fromHex, reversed } from './sha256.js';

export const GENESIS_BLOCK_HEX =
  '010000000000000000000000000000000000000000000000000000000000000000000000' +
  '3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a' +
  '29ab5f49ffff001d1dac2b7c' +
  '01' +
  '01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff' +
  '4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73' +
  'ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000';

export const BLOCK170_HEX =
  '0100000055bd840a78798ad0da853f68974f3d183e2bd1db6a842c1feecf222a00000000' +
  'ff104ccb05421ab93e63f8c3ce5c2c2e9dbb37de2764b3a3175c8166562cac7d' +
  '51b96a49ffff001d283e9e70' +
  '02' +
  '01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0102ffffffff0100f2052a01000000434104d46c4968bde02899d2aa0963367c7a6ce34eec332b32e42e5f3407e052d64ac625da6f0718e7b302140434bd725706957c092db53805b821a85b23a7ac61725bac00000000' +
  '0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd370400000000' +
  '4847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901' +
  'ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac' +
  '00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000';

// Output 0 of the coinbase of block 9, which the block 170 payment spends.
export const BLOCK9_COINBASE_TXID = '0437cd7f8525ceed2324359c2d0ba26006d92d856a9c20fa0241106ee5a597c9';
export const BLOCK9_OUTPUT_SCRIPT = '410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac';
export const BLOCK9_OUTPUT_VALUE = 5000000000n;

export const EXPECTED = {
  genesisHash: '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f',
  genesisMerkle: '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b',
  block170Hash: '00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee',
  block170Merkle: '7dac2c5666815c17a3b36427de37bb9d2e2c5ccec3f8633eb91a4205cb4c10ff',
  block170Prev: '000000002a22cfee1f2c846adbd12b3e183d4f97683f85dad08a79780a84bd55',
  block170Coinbase: 'b1fea52486ce0c62bb442b530a3f0132b826c74e473d1f2c220bfa78111c5082',
  payment: 'f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16',
};

export const displayHash = (bytes) => toHex(reversed(bytes));

// ---------- reader ----------

class Reader {
  constructor(bytes, base = 0) { this.b = bytes; this.p = 0; this.base = base; }
  take(n) {
    if (this.p + n > this.b.length) throw new Error('ran past the end of the data');
    const s = this.p;
    this.p += n;
    return { start: this.base + s, end: this.base + this.p, bytes: this.b.slice(s, s + n) };
  }
  u8() { const t = this.take(1); return { ...t, value: t.bytes[0] }; }
  u32() { const t = this.take(4); const b = t.bytes; return { ...t, value: (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0 }; }
  u64() {
    const t = this.take(8);
    let v = 0n;
    for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(t.bytes[i]);
    return { ...t, value: v };
  }
  compact() {
    const first = this.u8();
    if (first.value < 253) return first;
    if (first.value === 253) { const t = this.take(2); return { start: first.start, end: t.end, value: t.bytes[0] | (t.bytes[1] << 8) }; }
    const t = this.u32();
    return { start: first.start, end: t.end, value: t.value };
  }
}

export function parseTx(bytes, base = 0) {
  const r = new Reader(bytes, base);
  const start = base;
  const version = r.u32();
  const inCount = r.compact();
  const inputs = [];
  for (let i = 0; i < inCount.value; i++) {
    const prevHash = r.take(32);
    const prevIndex = r.u32();
    const scriptLen = r.compact();
    const script = r.take(scriptLen.value);
    const sequence = r.u32();
    const coinbase = toHex(prevHash.bytes) === '00'.repeat(32) && prevIndex.value === 0xffffffff;
    inputs.push({ prevHash, prevIndex, scriptLen, script, sequence, coinbase });
  }
  const outCount = r.compact();
  const outputs = [];
  for (let i = 0; i < outCount.value; i++) {
    const value = r.u64();
    const scriptLen = r.compact();
    const script = r.take(scriptLen.value);
    outputs.push({ value, scriptLen, script });
  }
  const lockTime = r.u32();
  const raw = bytes.slice(start - base, r.p);
  return { start, end: base + r.p, raw, version, inCount, inputs, outCount, outputs, lockTime, txid: displayHash(hash256(raw)) };
}

export function parseBlock(bytes) {
  const r = new Reader(bytes);
  const version = r.u32();
  const prev = r.take(32);
  const merkle = r.take(32);
  const time = r.u32();
  const bits = r.u32();
  const nonce = r.u32();
  const txCount = r.compact();
  const txs = [];
  for (let i = 0; i < txCount.value; i++) {
    const tx = parseTx(bytes.slice(r.p), r.p);
    txs.push(tx);
    r.p = tx.end;
  }
  if (r.p !== bytes.length) throw new Error('extra bytes after the last transaction');
  const ids = txs.map((t) => hash256(t.raw));
  let level = ids;
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const a = level[i];
      const b = i + 1 < level.length ? level[i + 1] : level[i];
      next.push(hash256(new Uint8Array([...a, ...b])));
    }
    level = next;
  }
  return {
    bytes, version, prev, merkle, time, bits, nonce, txCount, txs,
    hash: displayHash(hash256(bytes.slice(0, 80))),
    computedMerkle: displayHash(level[0]),
    storedMerkle: displayHash(merkle.bytes),
  };
}

// ---------- script disassembly (enough for these early scripts) ----------

const NAMES = { 0x00: 'OP_0', 0xac: 'OP_CHECKSIG', 0xab: 'OP_CODESEPARATOR', 0x76: 'OP_DUP', 0xa9: 'OP_HASH160', 0x88: 'OP_EQUALVERIFY', 0x6a: 'OP_RETURN' };

export function disassemble(script) {
  const out = [];
  let i = 0;
  while (i < script.length) {
    const op = script[i];
    const start = i;
    if (op > 0 && op < 76) {
      const data = script.slice(i + 1, i + 1 + op);
      out.push({ start, end: i + 1 + op, text: data.length + '-byte push', data });
      i += 1 + op;
    } else if (op >= 0x51 && op <= 0x60) {
      out.push({ start, end: i + 1, text: 'OP_' + (op - 0x50) });
      i++;
    } else {
      out.push({ start, end: i + 1, text: NAMES[op] || '0x' + op.toString(16).padStart(2, '0') });
      i++;
    }
  }
  return out;
}

// Turns script bytes into the text form the Script VM reads.
export function scriptToText(script) {
  return disassemble(script).map((d) => (d.data ? '0x' + toHex(d.data) : d.text)).join(' ');
}

export const genesisBlock = () => parseBlock(fromHex(GENESIS_BLOCK_HEX));
export const block170 = () => parseBlock(fromHex(BLOCK170_HEX));
