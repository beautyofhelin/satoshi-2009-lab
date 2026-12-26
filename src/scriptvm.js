// A step-by-step model of the Bitcoin script interpreter (EvalScript) as shipped
// in Bitcoin 0.1.0 (January 2009), with a second rule set that applies the limits
// and disabled opcodes present in Bitcoin 0.3.10 (August 2010).
//
// Signature opcodes (OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG,
// OP_CHECKMULTISIGVERIFY) need a transaction to check against. When a transaction
// context is given (the block 170 payment), OP_CHECKSIG and OP_CHECKSIGVERIFY
// check the real secp256k1 signature. Without one, the lab stops with a clear
// message when it reaches a signature opcode. The multisig opcodes always stop.

import { verifyEcdsa } from './secp256k1.js';
import { sha256, hash256, sha1, ripemd160, hash160, toHex, fromHex, utf8 } from './sha256.js';

export const RULESETS = {
  '2009': { id: '2009', label: 'Jan 2009 (v0.1.0)', version: 101 },
  '2010': { id: '2010', label: 'Aug 2010 (v0.3.10 lock-down)', version: 310 },
};

// The 15 opcodes switched off in the 0.3.10 script.cpp.
export const DISABLED_2010 = new Set([
  'OP_CAT', 'OP_SUBSTR', 'OP_LEFT', 'OP_RIGHT',
  'OP_INVERT', 'OP_AND', 'OP_OR', 'OP_XOR',
  'OP_2MUL', 'OP_2DIV', 'OP_MUL', 'OP_DIV', 'OP_MOD', 'OP_LSHIFT', 'OP_RSHIFT',
]);

// OP_VER, OP_VERIF and OP_VERNOTIF already returned false in 0.3.6 and later.
export const VER_DISABLED_2010 = new Set(['OP_VER', 'OP_VERIF', 'OP_VERNOTIF']);

const SIG_OPS = new Set(['OP_CHECKMULTISIG', 'OP_CHECKMULTISIGVERIFY']);
const CHECKSIG_OPS = new Set(['OP_CHECKSIG', 'OP_CHECKSIGVERIFY']);

// name -> byte value, from the opcodetype enum in Bitcoin 0.1.0 script.h
export const OPCODES = (() => {
  const names = [
    'OP_0', 'OP_PUSHDATA1', 'OP_PUSHDATA2', 'OP_PUSHDATA4', 'OP_1NEGATE', 'OP_RESERVED',
    'OP_1', 'OP_2', 'OP_3', 'OP_4', 'OP_5', 'OP_6', 'OP_7', 'OP_8', 'OP_9', 'OP_10',
    'OP_11', 'OP_12', 'OP_13', 'OP_14', 'OP_15', 'OP_16',
    'OP_NOP', 'OP_VER', 'OP_IF', 'OP_NOTIF', 'OP_VERIF', 'OP_VERNOTIF', 'OP_ELSE', 'OP_ENDIF',
    'OP_VERIFY', 'OP_RETURN',
    'OP_TOALTSTACK', 'OP_FROMALTSTACK', 'OP_2DROP', 'OP_2DUP', 'OP_3DUP', 'OP_2OVER', 'OP_2ROT',
    'OP_2SWAP', 'OP_IFDUP', 'OP_DEPTH', 'OP_DROP', 'OP_DUP', 'OP_NIP', 'OP_OVER', 'OP_PICK',
    'OP_ROLL', 'OP_ROT', 'OP_SWAP', 'OP_TUCK',
    'OP_CAT', 'OP_SUBSTR', 'OP_LEFT', 'OP_RIGHT', 'OP_SIZE',
    'OP_INVERT', 'OP_AND', 'OP_OR', 'OP_XOR', 'OP_EQUAL', 'OP_EQUALVERIFY', 'OP_RESERVED1', 'OP_RESERVED2',
    'OP_1ADD', 'OP_1SUB', 'OP_2MUL', 'OP_2DIV', 'OP_NEGATE', 'OP_ABS', 'OP_NOT', 'OP_0NOTEQUAL',
    'OP_ADD', 'OP_SUB', 'OP_MUL', 'OP_DIV', 'OP_MOD', 'OP_LSHIFT', 'OP_RSHIFT',
    'OP_BOOLAND', 'OP_BOOLOR', 'OP_NUMEQUAL', 'OP_NUMEQUALVERIFY', 'OP_NUMNOTEQUAL',
    'OP_LESSTHAN', 'OP_GREATERTHAN', 'OP_LESSTHANOREQUAL', 'OP_GREATERTHANOREQUAL', 'OP_MIN', 'OP_MAX',
    'OP_WITHIN',
    'OP_RIPEMD160', 'OP_SHA1', 'OP_SHA256', 'OP_HASH160', 'OP_HASH256', 'OP_CODESEPARATOR',
    'OP_CHECKSIG', 'OP_CHECKSIGVERIFY', 'OP_CHECKMULTISIG', 'OP_CHECKMULTISIGVERIFY',
  ];
  const map = { OP_0: 0 };
  let v = 76;
  for (const n of names.slice(1)) map[n] = v++;
  map.OP_FALSE = 0;
  map.OP_TRUE = map.OP_1;
  return map;
})();

export const OP_16 = OPCODES.OP_16;

// Browser safety caps. Bitcoin 0.1.0 had no size limits on script items.
export const LAB_LIMITS = { itemBytes: 4096, stackItems: 1000, steps: 20000 };

// ---------- script numbers (CBigNum MPI form, little-endian, sign bit 0x80) ----------

export function decodeNum(bytes) {
  if (bytes.length === 0) return 0n;
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    let b = bytes[i];
    if (i === bytes.length - 1) b &= 0x7f;
    n = (n << 8n) | BigInt(b);
  }
  return (bytes[bytes.length - 1] & 0x80) ? -n : n;
}

export function encodeNum(value) {
  let n = BigInt(value);
  if (n === 0n) return new Uint8Array(0);
  const neg = n < 0n;
  if (neg) n = -n;
  const out = [];
  while (n > 0n) { out.push(Number(n & 0xffn)); n >>= 8n; }
  if (out[out.length - 1] & 0x80) out.push(neg ? 0x80 : 0x00);
  else if (neg) out[out.length - 1] |= 0x80;
  return new Uint8Array(out);
}

// CBigNum::getint(): clamps to the 32-bit int range.
function getint(bytes) {
  const n = decodeNum(bytes);
  if (n > 2147483647n) return 2147483647;
  if (n < -2147483648n) return -2147483648;
  return Number(n);
}

function castToBool2009(bytes) {
  return decodeNum(bytes) !== 0n;
}

function castToBool2010(bytes) {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) {
      if (i === bytes.length - 1 && bytes[i] === 0x80) return false;
      return true;
    }
  }
  return false;
}

// ---------- parsing script text ----------

function pushForData(data) {
  // Returns the serialized bytes for pushing data, as CScript::operator<< does.
  if (data.length < 76) return { opcode: data.length, bytes: [data.length, ...data] };
  if (data.length <= 0xff) return { opcode: 76, bytes: [76, data.length, ...data] };
  return { opcode: 77, bytes: [77, data.length & 255, data.length >> 8, ...data] };
}

function tokenize(text) {
  const tokens = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "'" || c === '"') {
      let j = i + 1;
      let s = '';
      while (j < text.length && text[j] !== c) {
        if (text[j] === '\\' && j + 1 < text.length) { s += text[j + 1]; j += 2; continue; }
        s += text[j++];
      }
      if (j >= text.length) throw new Error('A quoted string is missing its closing quote.');
      tokens.push({ kind: 'string', value: s });
      i = j + 1;
      continue;
    }
    let j = i;
    while (j < text.length && !/\s/.test(text[j])) j++;
    tokens.push({ kind: 'word', value: text.slice(i, j) });
    i = j;
  }
  return tokens;
}

export function parseScript(text) {
  let tokens;
  try { tokens = tokenize(text); } catch (e) { return { ok: false, error: e.message, ops: [], bytes: new Uint8Array(0) }; }
  const ops = [];
  const bytes = [];
  for (const t of tokens) {
    const at = bytes.length;
    if (t.kind === 'string') {
      const data = utf8(t.value);
      const p = pushForData(data);
      ops.push({ at, kind: 'push', name: t.value === '' ? "''" : "'" + t.value + "'", data, opcode: p.opcode });
      bytes.push(...p.bytes);
      continue;
    }
    const w = t.value;
    if (/^-?\d+$/.test(w)) {
      const n = BigInt(w);
      if (n === 0n) {
        ops.push({ at, kind: 'push', name: '0', data: new Uint8Array(0), opcode: 0 });
        bytes.push(0);
      } else if (n === -1n) {
        ops.push({ at, kind: 'small', name: '-1', value: -1, opcode: OPCODES.OP_1NEGATE });
        bytes.push(OPCODES.OP_1NEGATE);
      } else if (n >= 1n && n <= 16n) {
        ops.push({ at, kind: 'small', name: String(n), value: Number(n), opcode: OPCODES.OP_1 + Number(n) - 1 });
        bytes.push(OPCODES.OP_1 + Number(n) - 1);
      } else {
        const data = encodeNum(n);
        const p = pushForData(data);
        ops.push({ at, kind: 'push', name: String(n), data, opcode: p.opcode });
        bytes.push(...p.bytes);
      }
      continue;
    }
    if (/^(0x)?[0-9a-fA-F]+$/.test(w) && w.toLowerCase().startsWith('0x')) {
      const h = w.slice(2);
      if (h.length % 2) return { ok: false, error: 'Hex data ' + w + ' needs an even number of digits.', ops: [], bytes: new Uint8Array(0) };
      const data = fromHex(h);
      const p = pushForData(data);
      ops.push({ at, kind: 'push', name: '0x' + h.toLowerCase(), data, opcode: p.opcode });
      bytes.push(...p.bytes);
      continue;
    }
    let name = w.toUpperCase();
    if (!name.startsWith('OP_')) name = 'OP_' + name;
    if (name === 'OP_FALSE') name = 'OP_0';
    if (name === 'OP_TRUE') name = 'OP_1';
    if (!(name in OPCODES)) return { ok: false, error: 'Unknown word: ' + w, ops: [], bytes: new Uint8Array(0) };
    const code = OPCODES[name];
    if (name === 'OP_0') {
      ops.push({ at, kind: 'push', name: 'OP_0', data: new Uint8Array(0), opcode: 0 });
      bytes.push(0);
    } else if (code >= OPCODES.OP_1 && code <= OPCODES.OP_16) {
      ops.push({ at, kind: 'small', name, value: code - OPCODES.OP_1 + 1, opcode: code });
      bytes.push(code);
    } else if (name === 'OP_1NEGATE') {
      ops.push({ at, kind: 'small', name, value: -1, opcode: code });
      bytes.push(code);
    } else {
      ops.push({ at, kind: 'op', name, opcode: code });
      bytes.push(code);
    }
  }
  for (let i = 0; i < ops.length; i++) ops[i].end = i + 1 < ops.length ? ops[i + 1].at : bytes.length;
  return { ok: true, ops, bytes: new Uint8Array(bytes) };
}

// ---------- the machine ----------

class ScriptError extends Error {
  constructor(message, kind = 'fail') { super(message); this.kind = kind; }
}

export function createMachine(text, ruleset = '2009', txContext = null) {
  const parsed = parseScript(text);
  const rules = RULESETS[ruleset] || RULESETS['2009'];
  const m = {
    text,
    ruleset: rules.id,
    ops: parsed.ops,
    bytes: parsed.bytes,
    pc: 0,
    stack: [],
    altstack: [],
    vfExec: [],
    opCount: 0,
    steps: 0,
    done: false,
    status: 'ready', // ready | running | pass | fail | capped | unsupported | parse
    reason: '',
    log: [],
    txContext,
    codeStart: 0,
  };
  if (!parsed.ok) {
    m.done = true;
    m.status = 'parse';
    m.reason = parsed.error;
  }
  return m;
}

function cloneStack(s) { return s.map((b) => b.slice()); }

function need(m, n, what) {
  if (m.stack.length < n) throw new ScriptError(what + ' needs ' + n + ' item' + (n > 1 ? 's' : '') + ' on the stack, but there ' + (m.stack.length === 1 ? 'is 1' : 'are ' + m.stack.length) + '.');
}

function checkItemSize(m, bytes) {
  if (bytes.length > LAB_LIMITS.itemBytes) {
    throw new ScriptError('Stopped by the lab: a stack item reached ' + bytes.length.toLocaleString('en-US') + ' bytes, over the lab cap of ' + LAB_LIMITS.itemBytes.toLocaleString('en-US') + ' bytes. Bitcoin 0.1.0 had no such limit.', 'capped');
  }
  if (m.ruleset === '2010' && bytes.length > 520) {
    throw new ScriptError('A stack item is ' + bytes.length + ' bytes, over the 520-byte limit added before v0.3.10.');
  }
}

function top(m, i) { return m.stack[m.stack.length + i]; }

function executing(m) { return !m.vfExec.includes(false); }

function finish(m) {
  m.done = true;
  if (m.ruleset === '2010' && m.vfExec.length) {
    m.status = 'fail';
    m.reason = 'The script ended inside an OP_IF without a matching OP_ENDIF.';
    return;
  }
  if (m.stack.length === 0) {
    m.status = 'fail';
    m.reason = 'The stack is empty at the end, so the script fails.';
    return;
  }
  const cast = m.ruleset === '2010' ? castToBool2010 : castToBool2009;
  if (cast(top(m, -1))) {
    m.status = 'pass';
    m.reason = 'The script ended with a true value on top of the stack.';
  } else {
    m.status = 'fail';
    m.reason = 'The script ended with a false value on top of the stack.';
  }
}

export function step(m) {
  if (m.done) return m;
  if (m.pc >= m.ops.length) { finish(m); return m; }
  if (++m.steps > LAB_LIMITS.steps) {
    m.done = true; m.status = 'capped'; m.reason = 'Stopped by the lab after ' + LAB_LIMITS.steps + ' steps.';
    return m;
  }
  const ins = m.ops[m.pc];
  const index = m.pc;
  m.pc++;
  const before = cloneStack(m.stack);
  let note = '';
  let skipped = false;
  try {
    if (m.ruleset === '2010') {
      if (m.bytes.length > 10000) throw new ScriptError('The script is over 10,000 bytes.');
      if (ins.kind === 'push' && ins.data.length > 520) throw new ScriptError('A pushed item is over 520 bytes.');
      if (ins.opcode > OP_16 && m.opCount++ > 200) throw new ScriptError('More than 201 opcodes.');
      if (DISABLED_2010.has(ins.name)) throw new ScriptError(ins.name + ' was disabled in v0.3.10 (August 2010), so the script fails right away.');
    }
    const fExec = executing(m);
    const isIfFamily = ins.opcode >= OPCODES.OP_IF && ins.opcode <= OPCODES.OP_ENDIF;
    if (fExec && ins.kind === 'push') {
      checkItemSize(m, ins.data);
      m.stack.push(ins.data.slice());
    } else if (fExec && ins.kind === 'small') {
      m.stack.push(encodeNum(ins.value));
    } else if (ins.kind !== 'push' && ins.kind !== 'small' && (fExec || isIfFamily)) {
      note = execOp(m, ins, fExec) || '';
    } else {
      skipped = true;
      note = 'Skipped: inside a branch that is not running.';
    }
    if (m.stack.length + m.altstack.length > LAB_LIMITS.stackItems) {
      throw new ScriptError('Stopped by the lab: more than 1,000 stack items.', 'capped');
    }
    if (m.ruleset === '2010' && m.stack.length + m.altstack.length > 1000) throw new ScriptError('More than 1,000 stack items.');
  } catch (e) {
    if (!(e instanceof ScriptError)) throw e;
    m.done = true;
    m.status = e.kind;
    m.reason = e.message;
  }
  m.log.push({ index, name: ins.name, before, after: cloneStack(m.stack), alt: cloneStack(m.altstack), note, skipped, status: m.status });
  if (!m.done && m.pc >= m.ops.length) finish(m);
  if (m.status === 'ready') m.status = 'running';
  return m;
}

export function runAll(m) {
  let guard = 0;
  while (!m.done && guard++ < LAB_LIMITS.steps + 5) step(m);
  return m;
}

export function runScript(text, ruleset = '2009', txContext = null) {
  return runAll(createMachine(text, ruleset, txContext));
}

function jumpToEnd(m) { m.pc = m.ops.length; }

function execOp(m, ins, fExec) {
  const name = ins.name;
  const s = m.stack;
  const cast = m.ruleset === '2010' ? castToBool2010 : castToBool2009;
  const TRUE = new Uint8Array([1]);
  const FALSE = new Uint8Array(0);

  if (m.ruleset === '2010' && VER_DISABLED_2010.has(name)) {
    throw new ScriptError(name + ' was already switched off by v0.3.10, so the script fails.');
  }
  if (SIG_OPS.has(name) || (CHECKSIG_OPS.has(name) && !m.txContext)) {
    throw new ScriptError(name + ' checks a signature against a transaction. This lab runs scripts on their own, so it stops here. Load the Block 170 payment preset to check a real signature.', 'unsupported');
  }
  if (CHECKSIG_OPS.has(name)) return checkSigOp(m, ins);

  switch (name) {
    case 'OP_NOP': return '';
    case 'OP_VER':
      s.push(encodeNum(RULESETS[m.ruleset].version));
      return 'Pushes the protocol version, ' + RULESETS[m.ruleset].version + ' in v0.1.0.';
    case 'OP_IF': case 'OP_NOTIF': case 'OP_VERIF': case 'OP_VERNOTIF': {
      let fValue = false;
      if (fExec) {
        need(m, 1, name);
        const v = top(m, -1);
        if (name === 'OP_VERIF' || name === 'OP_VERNOTIF') fValue = BigInt(RULESETS['2009'].version) >= decodeNum(v);
        else fValue = cast(v);
        if (name === 'OP_NOTIF' || name === 'OP_VERNOTIF') fValue = !fValue;
        s.pop();
      }
      m.vfExec.push(fValue);
      return '';
    }
    case 'OP_ELSE':
      if (!m.vfExec.length) throw new ScriptError('OP_ELSE without OP_IF.');
      m.vfExec[m.vfExec.length - 1] = !m.vfExec[m.vfExec.length - 1];
      return '';
    case 'OP_ENDIF':
      if (!m.vfExec.length) throw new ScriptError('OP_ENDIF without OP_IF.');
      m.vfExec.pop();
      return '';
    case 'OP_VERIFY': {
      need(m, 1, name);
      if (cast(top(m, -1))) { s.pop(); return 'Top item was true, so it is removed and the script goes on.'; }
      jumpToEnd(m);
      return 'Top item was false, so the script stops here and fails.';
    }
    case 'OP_RETURN':
      if (m.ruleset === '2010') throw new ScriptError('OP_RETURN makes the script fail right away in v0.3.6 and later, whatever is on the stack.');
      jumpToEnd(m);
      return 'OP_RETURN jumps to the end of the script. In Bitcoin 0.1.0 it does not make the script fail by itself: the result depends on what is left on top of the stack.';

    case 'OP_TOALTSTACK':
      need(m, 1, name);
      m.altstack.push(s.pop());
      return '';
    case 'OP_FROMALTSTACK':
      if (!m.altstack.length) throw new ScriptError('OP_FROMALTSTACK needs an item on the alt stack.');
      s.push(m.altstack.pop());
      return '';
    case 'OP_2DROP':
      need(m, 2, name);
      s.pop(); s.pop();
      return '';
    case 'OP_2DUP':
      need(m, 2, name);
      s.push(top(m, -2).slice(), top(m, -1).slice());
      return '';
    case 'OP_3DUP':
      need(m, 3, name);
      s.push(top(m, -3).slice(), top(m, -2).slice(), top(m, -1).slice());
      return '';
    case 'OP_2OVER':
      need(m, 4, name);
      s.push(top(m, -4).slice(), top(m, -3).slice());
      return '';
    case 'OP_2ROT': {
      need(m, 6, name);
      const moved = s.splice(s.length - 6, 2);
      s.push(...moved);
      return '';
    }
    case 'OP_2SWAP': {
      need(m, 4, name);
      const n = s.length;
      [s[n - 4], s[n - 2]] = [s[n - 2], s[n - 4]];
      [s[n - 3], s[n - 1]] = [s[n - 1], s[n - 3]];
      return '';
    }
    case 'OP_IFDUP':
      need(m, 1, name);
      if (cast(top(m, -1))) s.push(top(m, -1).slice());
      return '';
    case 'OP_DEPTH':
      s.push(encodeNum(s.length));
      return '';
    case 'OP_DROP':
      need(m, 1, name);
      s.pop();
      return '';
    case 'OP_DUP':
      need(m, 1, name);
      s.push(top(m, -1).slice());
      return '';
    case 'OP_NIP':
      need(m, 2, name);
      s.splice(s.length - 2, 1);
      return '';
    case 'OP_OVER':
      need(m, 2, name);
      s.push(top(m, -2).slice());
      return '';
    case 'OP_PICK': case 'OP_ROLL': {
      need(m, 2, name);
      const n = getint(s.pop());
      if (n < 0 || n >= s.length) throw new ScriptError(name + ' index ' + n + ' is out of range.');
      const v = top(m, -n - 1).slice();
      if (name === 'OP_ROLL') s.splice(s.length - n - 1, 1);
      s.push(v);
      return '';
    }
    case 'OP_ROT': {
      need(m, 3, name);
      const n = s.length;
      [s[n - 3], s[n - 2]] = [s[n - 2], s[n - 3]];
      [s[n - 2], s[n - 1]] = [s[n - 1], s[n - 2]];
      return '';
    }
    case 'OP_SWAP': {
      need(m, 2, name);
      const n = s.length;
      [s[n - 2], s[n - 1]] = [s[n - 1], s[n - 2]];
      return '';
    }
    case 'OP_TUCK':
      need(m, 2, name);
      s.splice(s.length - 2, 0, top(m, -1).slice());
      return '';

    case 'OP_CAT': {
      need(m, 2, name);
      const a = top(m, -2), b = top(m, -1);
      const joined = new Uint8Array(a.length + b.length);
      joined.set(a); joined.set(b, a.length);
      checkItemSize(m, joined);
      s[s.length - 2] = joined;
      s.pop();
      return 'Joined ' + a.length + ' + ' + b.length + ' bytes into ' + joined.length + ' bytes.';
    }
    case 'OP_SUBSTR': {
      need(m, 3, name);
      const v = top(m, -3);
      const begin = getint(top(m, -2));
      const end = begin + getint(top(m, -1));
      if (begin < 0 || end < begin) throw new ScriptError('OP_SUBSTR got a negative start or size.');
      const b = Math.min(begin, v.length), e = Math.min(end, v.length);
      s[s.length - 3] = v.slice(b, e);
      s.pop(); s.pop();
      return '';
    }
    case 'OP_LEFT': case 'OP_RIGHT': {
      need(m, 2, name);
      const v = top(m, -2);
      let size = getint(top(m, -1));
      if (size < 0) throw new ScriptError(name + ' got a negative size.');
      if (size > v.length) size = v.length;
      s[s.length - 2] = name === 'OP_LEFT' ? v.slice(0, size) : v.slice(v.length - size);
      s.pop();
      return '';
    }
    case 'OP_SIZE':
      need(m, 1, name);
      s.push(encodeNum(top(m, -1).length));
      return '';

    case 'OP_INVERT': {
      need(m, 1, name);
      const v = top(m, -1);
      for (let i = 0; i < v.length; i++) v[i] = ~v[i] & 255;
      return '';
    }
    case 'OP_AND': case 'OP_OR': case 'OP_XOR': {
      need(m, 2, name);
      const a = top(m, -2), b = top(m, -1);
      const len = Math.max(a.length, b.length);
      const out = new Uint8Array(len);
      for (let i = 0; i < len; i++) {
        const x = i < a.length ? a[i] : 0, y = i < b.length ? b[i] : 0;
        out[i] = name === 'OP_AND' ? x & y : name === 'OP_OR' ? x | y : x ^ y;
      }
      s[s.length - 2] = out;
      s.pop();
      return '';
    }
    case 'OP_EQUAL': case 'OP_EQUALVERIFY': {
      need(m, 2, name);
      const a = top(m, -2), b = top(m, -1);
      const eq = a.length === b.length && a.every((x, i) => x === b[i]);
      s.pop(); s.pop();
      s.push(eq ? TRUE : FALSE);
      if (name === 'OP_EQUALVERIFY') {
        if (eq) s.pop();
        else { jumpToEnd(m); return 'The two items were not equal, so OP_EQUALVERIFY stops the script.'; }
      }
      return '';
    }

    case 'OP_1ADD': case 'OP_1SUB': case 'OP_2MUL': case 'OP_2DIV':
    case 'OP_NEGATE': case 'OP_ABS': case 'OP_NOT': case 'OP_0NOTEQUAL': {
      need(m, 1, name);
      let bn = decodeNum(s.pop());
      switch (name) {
        case 'OP_1ADD': bn += 1n; break;
        case 'OP_1SUB': bn -= 1n; break;
        case 'OP_2MUL': bn <<= 1n; break;
        case 'OP_2DIV': bn >>= 1n; break;
        case 'OP_NEGATE': bn = -bn; break;
        case 'OP_ABS': if (bn < 0n) bn = -bn; break;
        case 'OP_NOT': bn = bn === 0n ? 1n : 0n; break;
        case 'OP_0NOTEQUAL': bn = bn !== 0n ? 1n : 0n; break;
      }
      const out = encodeNum(bn);
      checkItemSize(m, out);
      s.push(out);
      return '';
    }

    case 'OP_ADD': case 'OP_SUB': case 'OP_MUL': case 'OP_DIV': case 'OP_MOD':
    case 'OP_LSHIFT': case 'OP_RSHIFT': case 'OP_BOOLAND': case 'OP_BOOLOR':
    case 'OP_NUMEQUAL': case 'OP_NUMEQUALVERIFY': case 'OP_NUMNOTEQUAL':
    case 'OP_LESSTHAN': case 'OP_GREATERTHAN': case 'OP_LESSTHANOREQUAL':
    case 'OP_GREATERTHANOREQUAL': case 'OP_MIN': case 'OP_MAX': {
      need(m, 2, name);
      const bn1 = decodeNum(top(m, -2));
      const bn2 = decodeNum(top(m, -1));
      let bn = 0n;
      const bitLen = (x) => (x < 0n ? -x : x).toString(2).length;
      switch (name) {
        case 'OP_ADD': bn = bn1 + bn2; break;
        case 'OP_SUB': bn = bn1 - bn2; break;
        case 'OP_MUL': bn = bn1 * bn2; break;
        case 'OP_DIV':
          if (bn2 === 0n) throw new ScriptError('OP_DIV by zero fails.');
          bn = bn1 / bn2; break;
        case 'OP_MOD':
          if (bn2 === 0n) throw new ScriptError('OP_MOD by zero fails.');
          bn = bn1 % bn2; break;
        case 'OP_LSHIFT':
          if (bn2 < 0n) throw new ScriptError('OP_LSHIFT with a negative shift fails.');
          if (bn2 > BigInt(LAB_LIMITS.itemBytes * 8)) throw new ScriptError('Stopped by the lab: shift of ' + bn2 + ' bits is too large for the browser.', 'capped');
          bn = bn1 << bn2; break;
        case 'OP_RSHIFT':
          if (bn2 < 0n) throw new ScriptError('OP_RSHIFT with a negative shift fails.');
          bn = bn2 > BigInt(bitLen(bn1) + 1) ? (bn1 < 0n ? -1n : 0n) : bn1 >> bn2; break;
        case 'OP_BOOLAND': bn = bn1 !== 0n && bn2 !== 0n ? 1n : 0n; break;
        case 'OP_BOOLOR': bn = bn1 !== 0n || bn2 !== 0n ? 1n : 0n; break;
        case 'OP_NUMEQUAL': case 'OP_NUMEQUALVERIFY': bn = bn1 === bn2 ? 1n : 0n; break;
        case 'OP_NUMNOTEQUAL': bn = bn1 !== bn2 ? 1n : 0n; break;
        case 'OP_LESSTHAN': bn = bn1 < bn2 ? 1n : 0n; break;
        case 'OP_GREATERTHAN': bn = bn1 > bn2 ? 1n : 0n; break;
        case 'OP_LESSTHANOREQUAL': bn = bn1 <= bn2 ? 1n : 0n; break;
        case 'OP_GREATERTHANOREQUAL': bn = bn1 >= bn2 ? 1n : 0n; break;
        case 'OP_MIN': bn = bn1 < bn2 ? bn1 : bn2; break;
        case 'OP_MAX': bn = bn1 > bn2 ? bn1 : bn2; break;
      }
      s.pop(); s.pop();
      const out = encodeNum(bn);
      checkItemSize(m, out);
      s.push(out);
      if (name === 'OP_NUMEQUALVERIFY') {
        if (cast(top(m, -1))) s.pop();
        else { jumpToEnd(m); return 'The two numbers were not equal, so OP_NUMEQUALVERIFY stops the script.'; }
      }
      return '';
    }
    case 'OP_WITHIN': {
      need(m, 3, name);
      const x = decodeNum(top(m, -3)), min = decodeNum(top(m, -2)), max = decodeNum(top(m, -1));
      s.pop(); s.pop(); s.pop();
      s.push(min <= x && x < max ? TRUE : FALSE);
      return '';
    }

    case 'OP_RIPEMD160': case 'OP_SHA1': case 'OP_SHA256': case 'OP_HASH160': case 'OP_HASH256': {
      need(m, 1, name);
      const v = s.pop();
      const fn = { OP_RIPEMD160: ripemd160, OP_SHA1: sha1, OP_SHA256: sha256, OP_HASH160: hash160, OP_HASH256: hash256 }[name];
      s.push(fn(v));
      return '';
    }
    case 'OP_CODESEPARATOR':
      m.codeStart = ins.end;
      return 'Marks where signature hashing starts. It has no effect on the stack.';
    case 'OP_RESERVED': case 'OP_RESERVED1': case 'OP_RESERVED2':
    case 'OP_PUBKEY': case 'OP_PUBKEYHASH':
      throw new ScriptError(name + ' is not a valid opcode to run.');
    default:
      throw new ScriptError(name + ' is not supported.');
  }
}

// ---------- display helpers ----------


// ---------- signature checking ----------

function findAndDelete(script, pattern) {
  if (!pattern.length) return script;
  const out = [];
  let i = 0;
  while (i < script.length) {
    let match = i + pattern.length <= script.length;
    if (match) for (let j = 0; j < pattern.length; j++) if (script[i + j] !== pattern[j]) { match = false; break; }
    if (match) { i += pattern.length; continue; }
    out.push(script[i]);
    i++;
  }
  return new Uint8Array(out);
}

function pushBytes(data) {
  if (data.length < 76) return [data.length, ...data];
  if (data.length < 256) return [0x4c, data.length, ...data];
  return [0x4d, data.length & 255, data.length >> 8, ...data];
}

function le(n, size) {
  const out = [];
  let v = BigInt(n);
  for (let i = 0; i < size; i++) { out.push(Number(v & 255n)); v >>= 8n; }
  return out;
}

function compactLen(n) {
  if (n < 253) return [n];
  if (n <= 0xffff) return [253, n & 255, n >> 8];
  return [254, ...le(n, 4)];
}

// Legacy SignatureHash for SIGHASH_ALL, as script.cpp writes it:
// every input script is blanked, the signed input gets scriptCode, and the hash type is appended.
export function signatureHashAll(txBytes, nIn, scriptCode) {
  const tx = parseTxBytes(txBytes);
  const out = [];
  out.push(...le(tx.version, 4));
  out.push(...compactLen(tx.inputs.length));
  tx.inputs.forEach((inp, i) => {
    out.push(...inp.prevHash, ...le(inp.prevIndex, 4));
    if (i === nIn) out.push(...compactLen(scriptCode.length), ...scriptCode);
    else out.push(0);
    out.push(...le(inp.sequence, 4));
  });
  out.push(...compactLen(tx.outputs.length));
  for (const o of tx.outputs) out.push(...le(o.value, 8), ...compactLen(o.script.length), ...o.script);
  out.push(...le(tx.lockTime, 4));
  out.push(...le(1, 4)); // nHashType SIGHASH_ALL
  return hash256(new Uint8Array(out));
}

function parseTxBytes(b) {
  let p = 0;
  const rd = (n) => { const s = b.slice(p, p + n); p += n; return s; };
  const u = (n) => { let v = 0n; const s = rd(n); for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(s[i]); return v; };
  const comp = () => { const f = b[p++]; if (f < 253) return f; if (f === 253) return Number(u(2)); if (f === 254) return Number(u(4)); return Number(u(8)); };
  const version = Number(u(4));
  const inputs = [];
  const nin = comp();
  for (let i = 0; i < nin; i++) {
    const prevHash = rd(32);
    const prevIndex = Number(u(4));
    const sl = comp();
    rd(sl);
    const sequence = Number(u(4));
    inputs.push({ prevHash, prevIndex, sequence });
  }
  const outputs = [];
  const nout = comp();
  for (let i = 0; i < nout; i++) {
    const value = u(8);
    const sl = comp();
    outputs.push({ value, script: rd(sl) });
  }
  const lockTime = Number(u(4));
  return { version, inputs, outputs, lockTime };
}

function checkSigOp(m, ins) {
  const name = ins.name;
  const s = m.stack;
  need(m, 2, name);
  const vchSig = top(m, -2);
  const vchPubKey = top(m, -1);
  // scriptCode: from the last OP_CODESEPARATOR to the end of the script
  let scriptCode = m.bytes.slice(m.codeStart);
  scriptCode = findAndDelete(scriptCode, new Uint8Array([OPCODES.OP_CODESEPARATOR]));
  scriptCode = findAndDelete(scriptCode, new Uint8Array(pushBytes(vchSig)));
  let ok = false;
  let why = '';
  if (vchSig.length === 0) {
    why = 'the signature is empty';
  } else {
    const hashType = vchSig[vchSig.length - 1];
    if (hashType !== 1) {
      why = 'this lab checks SIGHASH_ALL signatures only, and this one ends with 0x' + hashType.toString(16).padStart(2, '0');
    } else {
      const sighash = signatureHashAll(m.txContext.txBytes, m.txContext.inputIndex, scriptCode);
      m.lastSigHash = sighash;
      ok = verifyEcdsa(sighash, vchSig.slice(0, -1), vchPubKey);
      why = ok ? '' : 'the signature does not match this public key and this transaction';
    }
  }
  s.pop();
  s.pop();
  s.push(ok ? new Uint8Array([1]) : new Uint8Array(0));
  if (name === 'OP_CHECKSIGVERIFY') {
    if (ok) { s.pop(); return 'The signature is valid, so the true value is removed and the script goes on.'; }
    jumpToEnd(m);
    return 'The signature is not valid (' + why + '), so the script stops and fails.';
  }
  return ok
    ? 'The signature matches the public key and the transaction, so OP_CHECKSIG pushes true.'
    : 'OP_CHECKSIG pushes false: ' + why + '.';
}

export function describeItem(bytes) {
  const hex = toHex(bytes);
  let text = '';
  if (bytes.length) {
    try {
      const t = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      if (/^[\x20-\x7e]+$/.test(t)) text = t;
    } catch { /* not text */ }
  }
  let num = null;
  if (bytes.length <= 8) num = decodeNum(bytes);
  return { hex, text, num, size: bytes.length };
}

export function stackBytes(stack) {
  return stack.reduce((n, b) => n + b.length, 0);
}

// ---------- presets ----------

export const PRESETS = [
  {
    id: 'block170',
    title: 'Block 170 payment (P2PK)',
    script: '',
    tx: true,
    summary: 'The real spend in block 170. The scriptSig pushes the signature, OP_CODESEPARATOR marks where the signed part starts, and the scriptPubKey of the block 9 output pushes its public key and runs OP_CHECKSIG. The lab checks the real secp256k1 signature against the transaction.',
  },
  {
    id: 'cat',
    title: 'OP_CAT and doubling',
    script: "'ab' OP_DUP OP_CAT OP_DUP OP_CAT OP_DUP OP_CAT OP_DUP OP_CAT OP_DUP OP_CAT OP_DUP OP_CAT OP_DUP OP_CAT OP_DUP OP_CAT OP_DUP OP_CAT OP_DUP OP_CAT OP_DUP OP_CAT OP_DUP OP_CAT",
    summary: 'Each OP_DUP OP_CAT pair doubles the top item: 2, 4, 8, 16 bytes and so on. Twelve rounds turn 2 bytes into 8,192. Bitcoin 0.1.0 had no size limit on stack items.',
  },
  {
    id: 'mul',
    title: 'OP_MUL and OP_DIV',
    script: '6 7 OP_MUL 3 OP_DIV 14 OP_EQUAL',
    summary: '6 times 7 is 42, divided by 3 is 14. Plain arithmetic on chain, allowed in January 2009.',
  },
  {
    id: 'slice',
    title: 'OP_SUBSTR and OP_LEFT',
    script: "'satoshi nakamoto' OP_DUP 0 7 OP_SUBSTR 'satoshi' OP_EQUALVERIFY 8 OP_LEFT 'satoshi ' OP_EQUAL",
    summary: 'Cuts bytes out of a string by position. OP_SUBSTR takes a start and a length, OP_LEFT keeps the first bytes.',
  },
  {
    id: 'bits',
    title: 'OP_XOR and OP_AND lock',
    script: "0x1f2f3f 0x555555 OP_XOR OP_DUP 0x4a7a6a OP_EQUALVERIFY 0x0f0f0f OP_AND 0x0a0a0a OP_EQUAL",
    summary: 'XORs three bytes with 0x555555, checks the result, then masks it with OP_AND. A small bitwise lock.',
  },
  {
    id: 'shift',
    title: 'OP_LSHIFT and OP_MUL',
    script: '3 OP_DUP OP_ADD 3 OP_MUL 18 OP_EQUALVERIFY 1 4 OP_LSHIFT 16 OP_EQUAL',
    summary: '3 + 3 is 6, 6 times 3 is 18, and the check against 18 passes. Then 1 shifted left by 4 bits is 16. OP_MUL and OP_LSHIFT worked in January 2009 and were switched off by v0.3.10.',
  },
  {
    id: 'return',
    title: 'OP_RETURN leaves the stack',
    script: '1 OP_RETURN 0',
    summary: 'In Bitcoin 0.1.0, OP_RETURN only jumps to the end of the script. The 1 stays on top, so the script passes, and the 0 after OP_RETURN is never read. From v0.3.6 on, OP_RETURN makes the script fail right away, so under the Aug 2010 rules this fails.',
  },
  {
    id: 'hash',
    title: 'Hash lock',
    script: "'satoshi' OP_SHA256 0xda2876b3eb31edb4436fa4650673fc6f01f90de2f1793c4ec332b2387b09726f OP_EQUAL",
    summary: 'Hashes the word satoshi with SHA-256 and checks it against the known digest. OP_SHA256 was kept, so this passes under both rule sets.',
  },
];
