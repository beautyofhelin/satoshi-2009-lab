import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { sha256, hash256, sha1, ripemd160, hash160, toHex, utf8 } from '../src/sha256.js';
import { GENESIS, evaluateGenesis, buildCoinbaseTx, bitsToTarget, targetHex, mineDemo } from '../src/genesis.js';
import {
  runScript, createMachine, step, parseScript, decodeNum, encodeNum, PRESETS, DISABLED_2010, OPCODES,
} from '../src/scriptvm.js';

const hex = (b) => Buffer.from(b).toString('hex');
const nodeHash = (name, s) => createHash(name).update(s).digest('hex');

test('hash functions match Node crypto', () => {
  for (const s of ['', 'abc', 'The Times 03/Jan/2009 Chancellor on brink of second bailout for banks', 'x'.repeat(64), 'y'.repeat(119)]) {
    assert.equal(toHex(sha256(utf8(s))), nodeHash('sha256', s));
    assert.equal(toHex(sha1(utf8(s))), nodeHash('sha1', s));
    assert.equal(toHex(ripemd160(utf8(s))), nodeHash('ripemd160', s));
  }
  assert.equal(toHex(hash160(utf8('abc'))), nodeHash('ripemd160', createHash('sha256').update('abc').digest()));
});

test('Genesis coinbase transaction matches the block on the network', () => {
  const tx = hex(buildCoinbaseTx());
  assert.equal(tx.length / 2, 204);
  assert.equal(toHex(hash256(buildCoinbaseTx())), '3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a');
  assert.ok(tx.includes(Buffer.from(GENESIS.headline).toString('hex')));
  assert.ok(tx.startsWith('01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d010445'));
});

test('Genesis header is the exact 80 bytes and hashes to the Genesis hash', () => {
  const r = evaluateGenesis();
  assert.equal(r.header.length, 80);
  assert.equal(
    hex(r.header),
    '01000000' + '00'.repeat(32) + '3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a' + '29ab5f49' + 'ffff001d' + '1dac2b7c',
  );
  assert.equal(r.hash, '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f');
  assert.equal(r.merkleRoot, GENESIS.merkleRoot);
  assert.equal(r.meetsTarget, true);
  assert.equal(r.isGenesisHash, true);
  assert.equal(targetHex(bitsToTarget(0x1d00ffff)), '00000000ffff0000000000000000000000000000000000000000000000000000');
});

test('changing the nonce by one or the headline breaks the Genesis hash', () => {
  const n = evaluateGenesis({ nonce: GENESIS.nonce + 1 });
  assert.equal(n.meetsTarget, false);
  assert.notEqual(n.hash, GENESIS.hash);
  const h = evaluateGenesis({ headline: GENESIS.headline + '.' });
  assert.notEqual(h.merkleRoot, GENESIS.merkleRoot);
  assert.equal(h.meetsTarget, false);
  const back = evaluateGenesis({ nonce: GENESIS.nonce, headline: GENESIS.headline });
  assert.equal(back.hash, GENESIS.hash);
});

test('demo miner finds a nonce whose hash starts with 0000 and it verifies', () => {
  const m = mineDemo({});
  assert.equal(m.found, true);
  assert.ok(m.hash.startsWith('0000'));
  const check = evaluateGenesis({ nonce: m.nonce });
  assert.equal(check.hash, m.hash);
  assert.ok(m.tries < 1000000);
  const custom = mineDemo({ headline: 'hello from the lab' });
  assert.equal(custom.found, true);
  assert.equal(evaluateGenesis({ headline: 'hello from the lab', nonce: custom.nonce }).hash, custom.hash);
});

test('script numbers round-trip like CBigNum', () => {
  for (const n of [0n, 1n, -1n, 127n, 128n, -128n, 255n, 256n, -32768n, 2083236893n, -5000000000n]) {
    assert.equal(decodeNum(encodeNum(n)), n);
  }
  assert.equal(hex(encodeNum(128n)), '8000');
  assert.equal(hex(encodeNum(-1n)), '81');
  assert.equal(decodeNum(Uint8Array.from([0x80])), 0n);
});

test('opcode values match the Bitcoin 0.1.0 script.h enum', () => {
  assert.equal(OPCODES.OP_DUP, 0x76);
  assert.equal(OPCODES.OP_CAT, 0x7e);
  assert.equal(OPCODES.OP_MUL, 0x95);
  assert.equal(OPCODES.OP_CHECKSIG, 0xac);
  assert.equal(DISABLED_2010.size, 15);
});

test('presets behave as described under both rule sets', () => {
  const expect = {
    cat: ['capped', 'fail'],
    mul: ['pass', 'fail'],
    slice: ['pass', 'fail'],
    bits: ['pass', 'fail'],
    hash: ['pass', 'pass'],
    shift: ['pass', 'fail'],
    return: ['pass', 'fail'],
    block170: null,
  };
  for (const p of PRESETS) {
    if (p.id === 'block170') continue;
    const [a, b] = expect[p.id];
    assert.equal(runScript(p.script, '2009').status, a, p.id + ' 2009');
    assert.equal(runScript(p.script, '2010').status, b, p.id + ' 2010');
  }
});

test('OP_DUP OP_CAT doubles the stack bytes and stops at the lab cap', () => {
  const m = createMachine(PRESETS.find((p) => p.id === 'cat').script, '2009');
  const sizes = [];
  while (!m.done) {
    step(m);
    sizes.push(m.stack.reduce((n, b) => n + b.length, 0));
  }
  assert.equal(m.status, 'capped');
  assert.deepEqual(sizes.slice(0, 6), [2, 4, 4, 8, 8, 16]);
  assert.ok(Math.max(...sizes) <= 2 * 4096);
  assert.match(m.reason, /4,096/);
});

test('disabled opcodes fail in 2010 even inside a branch that is not running', () => {
  const s = "0 OP_IF OP_CAT OP_ENDIF 1";
  assert.equal(runScript(s, '2009').status, 'pass');
  const m = runScript(s, '2010');
  assert.equal(m.status, 'fail');
  assert.match(m.reason, /OP_CAT was disabled/);
});

test('arithmetic, slicing and bitwise ops give the 2009 results', () => {
  const top = (m) => hex(m.stack[m.stack.length - 1]);
  assert.equal(top(runScript('6 7 OP_MUL')), '2a');
  assert.equal(top(runScript('-7 2 OP_DIV')), '83');
  assert.equal(top(runScript('-7 2 OP_MOD')), '81'); // remainder takes the sign of the dividend
  assert.equal(top(runScript('7 2 OP_MOD')), '01');
  assert.equal(runScript('1 0 OP_DIV').status, 'fail');
  assert.equal(top(runScript("'bitcoin' 3 OP_RIGHT")), Buffer.from('oin').toString('hex'));
  assert.equal(top(runScript("'bitcoin' 3 OP_LEFT")), Buffer.from('bit').toString('hex'));
  assert.equal(top(runScript("'abcdef' 2 3 OP_SUBSTR")), Buffer.from('cde').toString('hex'));
  assert.equal(top(runScript('0xff OP_INVERT')), '00');
  assert.equal(top(runScript('0x0f0f 0xf0 OP_OR')), 'ff0f');
  assert.equal(top(runScript('3 OP_2MUL')), '06');
  assert.equal(top(runScript('1 4 OP_LSHIFT')), '10');
  assert.equal(runScript('1 -1 OP_LSHIFT').status, 'fail');
  assert.equal(top(runScript("'satoshi' OP_SHA256")), nodeHash('sha256', 'satoshi'));
  assert.equal(top(runScript("'satoshi' OP_HASH256")), toHex(hash256(utf8('satoshi'))));
});

test('stepping matches running all at once', () => {
  const src = PRESETS.find((p) => p.id === 'slice').script;
  const m = createMachine(src, '2009');
  let n = 0;
  while (!m.done) { step(m); n++; }
  assert.equal(n, m.log.length);
  assert.equal(m.status, runScript(src, '2009').status);
});

test('bad input is reported, not crashed', () => {
  assert.equal(parseScript('hello').ok, false);
  assert.equal(runScript("'abc", '2009').status, 'parse');
  assert.equal(runScript('OP_DUP', '2009').status, 'fail');
  assert.equal(runScript('1 2 OP_CHECKSIG', '2009').status, 'unsupported');
  assert.equal(runScript('OP_VER', '2009').status, 'pass');
  assert.equal(runScript('OP_VER', '2010').status, 'fail');
});

test('negative zero is false in both rule sets', () => {
  assert.equal(runScript('0x80', '2009').status, 'fail');
  assert.equal(runScript('0x80', '2010').status, 'fail');
});
