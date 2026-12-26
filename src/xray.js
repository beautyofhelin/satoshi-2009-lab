// Byte maps for the Genesis block X-ray and the block 170 dissector.
// Every range comes from parsing the real bytes, not from hand-typed offsets.

import { toHex, reversed } from './sha256.js';
import { genesisBlock, block170, EXPECTED, disassemble, BLOCK9_COINBASE_TXID } from './chaindata.js';

const hx = (b) => toHex(b);
const grouped = (b) => hx(b).replace(/(..)/g, '$1 ').trim();
const revHex = (b) => toHex(reversed(b));

export function utcString(t) {
  const d = new Date(t * 1000);
  const mon = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getUTCMonth()];
  const p = (n) => String(n).padStart(2, '0');
  return d.getUTCDate() + ' ' + mon + ' ' + d.getUTCFullYear() + ', ' + p(d.getUTCHours()) + ':' + p(d.getUTCMinutes()) + ':' + p(d.getUTCSeconds()) + ' UTC';
}

export function btc(sat) {
  const whole = sat / 100000000n;
  const frac = (sat % 100000000n).toString().padStart(8, '0');
  return whole.toString() + '.' + frac + ' BTC';
}

function f(id, group, name, start, end, value, note) {
  return { id, group, name, start, end, value, note };
}

function headerFields(b, prefix, notes) {
  return [
    f(prefix + 'ver', 'head', 'Version', 0, 4, String(b.version.value), notes.ver),
    f(prefix + 'prev', 'head', 'Previous block hash', 4, 36, revHex(b.prev.bytes), notes.prev),
    f(prefix + 'mr', 'head', 'Merkle root', 36, 68, revHex(b.merkle.bytes), notes.mr),
    f(prefix + 'time', 'head', 'Timestamp', 68, 72, b.time.value + ' = ' + utcString(b.time.value), notes.time),
    f(prefix + 'bits', 'head', 'Bits', 72, 76, '0x' + b.bits.value.toString(16).padStart(8, '0'), notes.bits),
    f(prefix + 'nonce', 'head', 'Nonce', 76, 80, b.nonce.value.toLocaleString('en-US'), notes.nonce),
    f(prefix + 'ntx', 'head', 'Transaction count', 80, b.txs[0].start, String(b.txCount.value), notes.ntx),
  ];
}

function asciiOf(b) {
  let s = '';
  for (const x of b) { if (x < 0x20 || x > 0x7e) return ''; s += String.fromCharCode(x); }
  return s;
}

function coinbaseNote(data, text) {
  if (text) return 'Text written into the coinbase by whoever made the block.';
  if (data.length === 4) return 'The bits value 0x1d00ffff, the proof-of-work target in compact form, written into the coinbase.';
  if (data.length === 1) return 'A small number pushed into the coinbase: ' + data[0] + '.';
  return '';
}

function txFields(tx, prefix, label, opts = {}) {
  const out = [];
  out.push(f(prefix + 'ver', 'tx', label + ': version', tx.start, tx.start + 4, String(tx.version.value), 'Transaction format version 1.'));
  out.push(f(prefix + 'nin', 'tx', label + ': input count', tx.start + 4, tx.inputs[0].prevHash.start, String(tx.inCount.value), ''));
  tx.inputs.forEach((inp, i) => {
    const tag = tx.inputs.length > 1 ? ' input ' + i : ' input';
    if (inp.coinbase) {
      out.push(f(prefix + 'in' + i + 'prev', 'in', label + tag + ': previous output', inp.prevHash.start, inp.prevIndex.end,
        'all zeros, index 0xffffffff', 'A coinbase input spends nothing. It is where the block reward comes from.'));
    } else {
      out.push(f(prefix + 'in' + i + 'prev', 'in', label + tag + ': previous txid', inp.prevHash.start, inp.prevHash.end,
        revHex(inp.prevHash.bytes), opts.prevNote || 'The transaction that holds the output being spent.'));
      out.push(f(prefix + 'in' + i + 'idx', 'in', label + tag + ': output index', inp.prevIndex.start, inp.prevIndex.end,
        String(inp.prevIndex.value), 'Which output of that earlier transaction is being spent.'));
    }
    out.push(f(prefix + 'in' + i + 'slen', 'in', label + tag + ': script length', inp.scriptLen.start, inp.scriptLen.end, inp.script.bytes.length + ' bytes', ''));
    const parts = disassemble(inp.script.bytes);
    parts.forEach((p, k) => {
      const s = inp.script.start + p.start;
      const e = inp.script.start + p.end;
      if (!p.data) return;
      if (inp.coinbase) {
        const text = asciiOf(p.data);
        out.push(f(prefix + 'in' + i + 'cb' + k, 'script', label + ': coinbase data ' + (k + 1), s, e,
          text ? '"' + text + '"' : grouped(p.data), coinbaseNote(p.data, text)));
      } else {
        out.push(f(prefix + 'in' + i + 'sig', 'sig', label + ': signature (scriptSig)', s, e, grouped(p.data),
          'A DER-encoded ECDSA signature of ' + (p.data.length - 1) + ' bytes, plus the hash type byte 0x' + p.data[p.data.length - 1].toString(16).padStart(2, '0') + ' (SIGHASH_ALL) at the end.'));
      }
    });
    out.push(f(prefix + 'in' + i + 'seq', 'in', label + tag + ': sequence', inp.sequence.start, inp.sequence.end, '0x' + inp.sequence.value.toString(16), ''));
  });
  out.push(f(prefix + 'nout', 'tx', label + ': output count', tx.outCount.start, tx.outCount.end, String(tx.outCount.value), ''));
  tx.outputs.forEach((o, i) => {
    const tag = tx.outputs.length > 1 ? ' output ' + i : ' output';
    out.push(f(prefix + 'out' + i + 'val', 'out', label + tag + ': value', o.value.start, o.value.end,
      o.value.value.toLocaleString('en-US') + ' satoshis = ' + btc(o.value.value), opts.outNotes ? opts.outNotes[i] || '' : ''));
    out.push(f(prefix + 'out' + i + 'slen', 'out', label + tag + ': script length', o.scriptLen.start, o.scriptLen.end, o.script.bytes.length + ' bytes', ''));
    disassemble(o.script.bytes).forEach((p) => {
      const s = o.script.start + p.start;
      const e = o.script.start + p.end;
      if (p.data) {
        out.push(f(prefix + 'out' + i + 'pk', 'key', label + tag + ': public key', s, e, grouped(p.data),
          p.data.length === 65 && p.data[0] === 4
            ? 'An uncompressed public key: the byte 04, then the 32-byte X coordinate and the 32-byte Y coordinate. Paying straight to a public key like this is called P2PK.'
            : ''));
      } else {
        out.push(f(prefix + 'out' + i + 'op', 'key', label + tag + ': ' + p.text, s, e, p.text,
          p.text === 'OP_CHECKSIG' ? 'Checks a signature made with the private key that belongs to the public key before it.' : ''));
      }
    });
  });
  out.push(f(prefix + 'lock', 'tx', label + ': lock time', tx.lockTime.start, tx.lockTime.end, String(tx.lockTime.value), 'Zero means the transaction can go into any block.'));
  return out;
}

export function genesisXray() {
  const b = genesisBlock();
  const fields = headerFields(b, 'g-', {
    ver: 'Block format version 1.',
    prev: 'All zero bytes: there is no block before the Genesis block.',
    mr: 'The double SHA-256 of the single coinbase transaction. With one transaction, the Merkle root is just that transaction hash.',
    time: 'The time written into the Genesis header.',
    bits: 'The proof-of-work target in compact form: 486604799 in decimal, the same number written into the coinbase.',
    nonce: 'The number a miner changes while looking for a hash below the target.',
    ntx: 'The Genesis block holds one transaction, its coinbase.',
  });
  fields[1].value = '0 (no block before it)';
  const tf = txFields(b.txs[0], 'g-tx-', 'Coinbase');
  for (const x of tf) {
    if (x.id === 'g-tx-out0val') x.note = '50 BTC. This is the output that can never be spent (see below).';
    if (x.id === 'g-tx-in0cb2') { x.name = 'Coinbase: Times headline'; x.note = 'The Times headline of 3 January 2009, 69 characters. It shows the block could not have been made before that paper came out.'; }
    if (x.id === 'g-tx-in0cb0') x.note = 'The push 04ffff001d: the number 486604799, which is the bits value 0x1d00ffff, written little-endian.';
    if (x.id === 'g-tx-in0cb1') x.note = 'The push 0104: the number 4. main.cpp writes it as CBigNum(4).';
    if (x.id === 'g-tx-out0pk') x.note = 'An uncompressed 65-byte public key: the byte 04, then X and Y, 32 bytes each. main.cpp writes it as one big number, 0x5F1D...6704, which is stored little-endian, so the bytes in the block run in the opposite order.';
  }
  return { block: b, fields: fields.concat(tf) };
}

export function block170Xray() {
  const b = block170();
  const fields = headerFields(b, 'b-', {
    ver: 'Block format version 1.',
    prev: 'The hash of block 169.',
    mr: 'Built from the two transaction hashes in this block: hash both, join them, and hash again.',
    time: 'The time written into the header of block 170.',
    bits: 'The same easiest target as the Genesis block. Difficulty had not changed yet.',
    nonce: 'The nonce found by the miner of block 170.',
    ntx: 'Two transactions: the coinbase, and the payment.',
  });
  const cb = txFields(b.txs[0], 'b-cb-', 'Coinbase');
  for (const x of cb) if (x.id === 'b-cb-out0val') x.note = '50 BTC block reward to the miner of block 170.';
  const pay = txFields(b.txs[1], 'b-pay-', 'Payment', {
    prevNote: 'This input spends output 0 of the coinbase of block 9 (' + BLOCK9_COINBASE_TXID + '), worth 50 BTC.',
    outNotes: [
      'Output 0: 10 BTC, paid to a public key that is not the one the input spent.',
      'Output 1: 40 BTC, paid back to the same public key that the input spent. This is the change.',
    ],
  });
  return { block: b, fields: fields.concat(cb, pay) };
}

export function verifyAll() {
  const g = genesisBlock();
  const b = block170();
  return {
    genesisSize: g.bytes.length === 285,
    genesisHash: g.hash === EXPECTED.genesisHash,
    genesisMerkle: g.computedMerkle === EXPECTED.genesisMerkle && g.storedMerkle === EXPECTED.genesisMerkle,
    block170Size: b.bytes.length === 490,
    block170Hash: b.hash === EXPECTED.block170Hash,
    block170Merkle: b.computedMerkle === EXPECTED.block170Merkle && b.storedMerkle === EXPECTED.block170Merkle,
    paymentTxid: b.txs[1].txid === EXPECTED.payment,
    coinbaseTxid: b.txs[0].txid === EXPECTED.block170Coinbase,
  };
}
