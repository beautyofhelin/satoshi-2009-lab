import { test } from 'node:test';
import assert from 'node:assert/strict';

import { genesisBlock, block170, EXPECTED, BLOCK9_OUTPUT_SCRIPT, scriptToText, disassemble } from '../src/chaindata.js';
import { genesisXray, block170Xray, verifyAll, utcString } from '../src/xray.js';
import { fromHex, toHex, hash256, reversed } from '../src/sha256.js';
import { runScript, signatureHashAll } from '../src/scriptvm.js';
import { verifyEcdsa } from '../src/secp256k1.js';
import {
  subsidyAt, supplyThrough, totalSupply, formatBtc, retarget, bitsToTarget, targetToBits, isRetargetBoundary,
} from '../src/consensus.js';


test('Genesis block is the real 285 bytes, with the recorded hash and Merkle root', () => {
  const g = genesisBlock();
  assert.equal(g.bytes.length, 285);
  assert.equal(g.hash, '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f');
  assert.equal(g.storedMerkle, '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b');
  assert.equal(g.computedMerkle, g.storedMerkle);
  assert.equal(g.time.value, 1231006505);
  assert.equal(utcString(g.time.value), '3 Jan 2009, 18:15:05 UTC');
  assert.equal(g.bits.value, 0x1d00ffff);
  assert.equal(g.nonce.value, 2083236893);
  const tx = g.txs[0];
  assert.equal(tx.outputs[0].value.value, 5000000000n);
  const headline = Buffer.from(tx.inputs[0].script.bytes).toString('latin1');
  assert.ok(headline.includes('The Times 03/Jan/2009 Chancellor on brink of second bailout for banks'));
  const pk = tx.outputs[0].script.bytes;
  assert.equal(pk.length, 67);
  assert.equal(pk[0], 0x41);
  assert.equal(pk[1], 0x04);
  assert.equal(pk[66], 0xac);
});

test('Genesis X-ray fields cover every byte exactly once', () => {
  const { block, fields } = genesisXray();
  let prev = 0;
  for (const f of fields) { assert.equal(f.start, prev, f.name); assert.ok(f.end > f.start); prev = f.end; }
  assert.equal(prev, block.bytes.length);
  const headline = fields.find((f) => f.id === 'g-tx-in0cb2');
  assert.equal(headline.end - headline.start, 70);
});

test('Block 170 is the real 490 bytes and holds the payment f4184fc5...9e16', () => {
  const b = block170();
  assert.equal(b.bytes.length, 490);
  assert.equal(b.hash, EXPECTED.block170Hash);
  assert.equal(b.computedMerkle, EXPECTED.block170Merkle);
  assert.equal(toHex(reversed(b.prev.bytes)), EXPECTED.block170Prev);
  assert.equal(b.txs.length, 2);
  assert.equal(b.txs[0].txid, EXPECTED.block170Coinbase);
  const pay = b.txs[1];
  assert.equal(pay.txid, 'f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16');
  assert.equal(toHex(reversed(pay.inputs[0].prevHash.bytes)), '0437cd7f8525ceed2324359c2d0ba26006d92d856a9c20fa0241106ee5a597c9');
  assert.equal(pay.inputs[0].prevIndex.value, 0);
  assert.deepEqual(pay.outputs.map((o) => o.value.value), [1000000000n, 4000000000n]);
  // change goes back to the same key that was spent
  assert.equal(toHex(pay.outputs[1].script.bytes), BLOCK9_OUTPUT_SCRIPT);
  assert.notEqual(toHex(pay.outputs[0].script.bytes), BLOCK9_OUTPUT_SCRIPT);
  assert.equal(utcString(b.time.value), '12 Jan 2009, 03:30:25 UTC');
  const { fields } = block170Xray();
  let prev = 0;
  for (const f of fields) { assert.equal(f.start, prev, f.name); prev = f.end; }
  assert.equal(prev, 490);
  assert.ok(Object.values(verifyAll()).every(Boolean));
});

function block170Script() {
  const pay = block170().txs[1];
  return { pay, text: scriptToText(pay.inputs[0].script.bytes) + ' OP_CODESEPARATOR ' + scriptToText(fromHex(BLOCK9_OUTPUT_SCRIPT)) };
}

test('Block 170 payment passes in the Script VM with a real signature check', () => {
  const { pay, text } = block170Script();
  const ctx = { txBytes: pay.raw, inputIndex: 0 };
  for (const rules of ['2009', '2010']) {
    const m = runScript(text, rules, ctx);
    assert.equal(m.status, 'pass', rules + ': ' + m.reason);
    assert.equal(toHex(m.lastSigHash), '7a05c6145f10101e9d6325494245adf1297d80f8f38d4d576d57cdba220bcb19');
  }
  const names = runScript(text, '2009', ctx).log.map((l) => l.name);
  assert.equal(names.length, 4);
  assert.equal(names[1], 'OP_CODESEPARATOR');
  assert.equal(names[3], 'OP_CHECKSIG');
});

test('a changed transaction or a changed signature fails the check', () => {
  const { pay, text } = block170Script();
  const bad = pay.raw.slice();
  bad[bad.length - 6] ^= 0x01; // change an output byte
  assert.equal(runScript(text, '2009', { txBytes: bad, inputIndex: 0 }).status, 'fail');
  const flipped = text.replace('4e45e16932', '4e45e16933');
  assert.notEqual(flipped, text);
  assert.equal(runScript(flipped, '2009', { txBytes: pay.raw, inputIndex: 0 }).status, 'fail');
  // without a transaction the VM still stops with a note
  assert.equal(runScript(text, '2009').status, 'unsupported');
});

test('secp256k1 rejects malformed signatures', () => {
  const { pay } = block170Script();
  const sig = pay.inputs[0].script.bytes.slice(1, -1);
  const key = fromHex(BLOCK9_OUTPUT_SCRIPT).slice(1, 66);
  const h = signatureHashAll(pay.raw, 0, fromHex(BLOCK9_OUTPUT_SCRIPT));
  assert.equal(verifyEcdsa(h, sig, key), true);
  assert.equal(verifyEcdsa(h, sig.slice(0, -1), key), false);
  assert.equal(verifyEcdsa(h, sig, key.slice(0, 64)), false);
});

test('GetBlockValue halvings and the total supply', () => {
  assert.equal(subsidyAt(0), 5000000000n);
  assert.equal(subsidyAt(209999), 5000000000n);
  assert.equal(subsidyAt(210000), 2500000000n);
  assert.equal(subsidyAt(419999), 2500000000n);
  assert.equal(subsidyAt(420000), 1250000000n);
  assert.equal(subsidyAt(210000 * 33), 0n);
  assert.equal(totalSupply(), 2099999997690000n);
  assert.equal(formatBtc(totalSupply()), '20,999,999.97690000');
  // direct sum agrees with the era sum
  let direct = 0n;
  for (let h = 0; h < 210000 * 34; h++) direct += subsidyAt(h);
  assert.equal(direct, totalSupply());
  assert.equal(supplyThrough(0), 5000000000n);
  assert.equal(supplyThrough(209999), 210000n * 5000000000n);
});

test('compact bits round-trip', () => {
  for (const bits of [0x1d00ffff, 0x1d00fffe, 0x1c654657, 0x1b0404cb, 0x1a05db8b]) {
    assert.equal(targetToBits(bitsToTarget(bits)), bits, bits.toString(16));
  }
});

test('GetNextWorkRequired: 4x clamp, limits and retarget boundaries', () => {
  const bits = 0x1d00ffff;
  const twoWeeks = 14 * 86400;
  assert.equal(retarget({ bits, actualTimespan: twoWeeks }).newBits, bits);
  // faster than 3.5 days is clamped to 3.5 days: target becomes one quarter
  const fast = retarget({ bits, actualTimespan: 86400 });
  assert.equal(fast.clamp, 'low');
  assert.equal(fast.measured, twoWeeks / 4);
  assert.equal(fast.newTarget, bitsToTarget(bits) / 4n);
  // slower than 56 days is clamped to 56 days, but the result cannot go above the starting target
  const slow = retarget({ bits, actualTimespan: 100 * 86400 });
  assert.equal(slow.clamp, 'high');
  assert.equal(slow.newBits, bits);
  assert.equal(slow.capped, true);
  // from a harder target, 56 days makes it four times easier
  const harder = 0x1c00ffff;
  const easier = retarget({ bits: harder, actualTimespan: 100 * 86400 });
  assert.equal(easier.newTarget, bitsToTarget(harder) * 4n);
  const half = retarget({ bits: harder, actualTimespan: 7 * 86400 });
  assert.equal(half.newTarget, bitsToTarget(harder) / 2n);
  assert.equal(isRetargetBoundary(2015), true);
  assert.equal(isRetargetBoundary(2014), false);
  assert.equal(isRetargetBoundary(4031), true);
  assert.equal(isRetargetBoundary(170), false);
});

test('OP_RETURN in the 2009 rules leaves the top of the stack alone', () => {
  assert.equal(runScript('1 OP_RETURN 0', '2009').status, 'pass');
  assert.equal(runScript('1 OP_RETURN 0', '2010').status, 'fail');
  assert.equal(runScript('0 OP_RETURN', '2009').status, 'fail');
  assert.equal(runScript('OP_RETURN', '2009').status, 'fail');
  assert.equal(runScript('1 OP_RETURN', '2010').status, 'fail');
});

test('new presets behave as described', () => {
  assert.equal(runScript('3 OP_DUP OP_ADD 3 OP_MUL 18 OP_EQUALVERIFY 1 4 OP_LSHIFT 16 OP_EQUAL', '2009').status, 'pass');
  assert.equal(runScript('3 OP_DUP OP_ADD 3 OP_MUL 18 OP_EQUALVERIFY 1 4 OP_LSHIFT 16 OP_EQUAL', '2010').status, 'fail');
});

test('disassembly handles pushes', () => {
  const d = disassemble(fromHex('5102aabbac'));
  assert.deepEqual(d.map((x) => x.text), ['OP_1', '2-byte push', 'OP_CHECKSIG']);
});
