import { block170, BLOCK9_OUTPUT_SCRIPT, scriptToText } from './chaindata.js';
import { fromHex } from './sha256.js';
import { GENESIS, evaluateGenesis, mineDemo, targetHex, DEMO_ZEROS } from './genesis.js';
import { toHex } from './sha256.js';
import {
  PRESETS, createMachine, step, runAll, describeItem, stackBytes, DISABLED_2010,
} from './scriptvm.js';

const $ = (id) => document.getElementById(id);
const fmt = (n) => Number(n).toLocaleString('en-US');
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// ---------------- Genesis ----------------

const nonceInput = $('nonce');
const headlineInput = $('headline');
let minedNonce = null;

function readNonce() {
  const raw = nonceInput.value.trim();
  if (!/^\d{1,10}$/.test(raw)) return null;
  const n = Number(raw);
  if (n > 4294967295) return null;
  return n;
}

function fieldRow(name, value, bytes, sub, changed) {
  return '<div class="f-row' + (changed ? ' changed' : '') + '" role="row">' +
    '<span class="f-name" role="cell">' + name + '</span>' +
    '<span class="f-val mono" role="cell">' + esc(value) + (sub ? '<span class="f-sub">' + esc(sub) + '</span>' : '') + '</span>' +
    '<span class="f-bytes mono" role="cell">' + bytes + '</span></div>';
}

function groupHex(hex) {
  return hex.replace(/(..)/g, '$1 ').trim();
}

function renderHeaderHex(header) {
  const cls = (i) => i < 4 ? 'b-ver' : i < 36 ? 'b-prev' : i < 68 ? 'b-mr' : i < 72 ? 'b-time' : i < 76 ? 'b-bits' : 'b-nonce';
  let out = '';
  for (let off = 0; off < 80; off += 16) {
    let line = '';
    for (let i = off; i < off + 16; i++) line += '<span class="hex-b ' + cls(i) + '">' + toHex([header[i]]) + '</span> ';
    out += '<div class="hex-line"><span class="hex-off">' + off.toString(16).padStart(4, '0') + '</span><span>' + line.trim() + '</span></div>';
  }
  $('hexdump').innerHTML = out;
}

function colourHash(hash, ok) {
  let i = 0;
  while (i < hash.length && hash[i] === '0') i++;
  return '<span class="z">' + hash.slice(0, i) + '</span>' + hash.slice(i);
}

function renderGenesis() {
  const nonce = readNonce();
  nonceInput.classList.toggle('invalid', nonce === null);
  const headline = headlineInput.value;
  const useNonce = nonce === null ? GENESIS.nonce : nonce;
  const r = evaluateGenesis({ headline, nonce: useNonce });
  const h = r.header;
  const nonceChanged = useNonce !== GENESIS.nonce;
  const headlineChanged = headline !== GENESIS.headline;

  $('fields').innerHTML =
    '<div class="f-row f-head" role="row"><span role="columnheader">Field</span><span role="columnheader">Value</span><span role="columnheader">Bytes in header</span></div>' +
    fieldRow('Version', '1', groupHex(toHex(h.slice(0, 4))), '', false) +
    fieldRow('Previous block', '0 (no block before it)', groupHex(toHex(h.slice(4, 36))), '', false) +
    fieldRow('Merkle root', r.merkleRoot, groupHex(toHex(h.slice(36, 68))), headlineChanged ? 'changed with the headline' : 'coinbase txid, reversed', headlineChanged) +
    fieldRow('Time', String(GENESIS.time), groupHex(toHex(h.slice(68, 72))), '3 Jan 2009, 18:15:05 UTC', false) +
    fieldRow('Bits', '0x1d00ffff', groupHex(toHex(h.slice(72, 76))), 'compact form of the target', false) +
    fieldRow('Nonce', nonce === null ? 'not a valid nonce' : fmt(useNonce), groupHex(toHex(h.slice(76, 80))), '', nonceChanged);

  renderHeaderHex(h);
  $('cb-hex').textContent = groupHex(toHex(r.tx));
  $('cb-len').textContent = r.tx.length + ' bytes';
  $('gen-merkle').textContent = r.merkleRoot;
  $('gen-txinfo').textContent = r.tx.length + ' bytes, txid ' + r.merkleRoot;
  $('gen-target').textContent = targetHex(r.target);

  const hashEl = $('gen-hash');
  const status = $('gen-status');
  const verdict = $('gen-verdict');
  hashEl.innerHTML = colourHash(r.hash);
  status.className = 'status mono';
  verdict.className = 'verdict';

  if (nonce === null) {
    status.textContent = 'BAD NONCE';
    status.classList.add('status-bad');
    verdict.classList.add('bad');
    verdict.textContent = 'Enter a nonce from 0 to 4,294,967,295. Showing the hash for the Genesis nonce.';
  } else if (r.meetsTarget && r.isGenesisHash) {
    status.textContent = 'VALID';
    status.classList.add('status-ok');
    verdict.classList.add('ok');
    verdict.textContent = 'VALID · MEETS 2009 TARGET. The hash matches the Genesis block recorded in main.cpp.';
  } else if (r.meetsTarget) {
    status.textContent = 'MEETS TARGET';
    status.classList.add('status-demo');
    verdict.classList.add('demo');
    verdict.textContent = 'This header meets the 2009 target, but it is not the Genesis block.';
  } else {
    status.textContent = 'INVALID';
    status.classList.add('status-bad');
    verdict.classList.add('bad');
    const why = [];
    if (nonceChanged) why.push('the nonce changed');
    if (headlineChanged) why.push('the headline changed the Merkle root');
    verdict.textContent = 'INVALID · ABOVE 2009 TARGET. ' + (why.length ? 'Because ' + why.join(' and ') + ', the' : 'The') + ' hash no longer starts with enough zeros. It has ' + r.leadingZeros + ' leading zero hex digits.';
  }

  if (minedNonce !== null && useNonce === minedNonce.nonce && headline === minedNonce.headline) {
    status.textContent = 'DEMO TARGET MET';
    status.className = 'status status-demo mono';
  }
}

nonceInput.addEventListener('input', () => { renderGenesis(); });
headlineInput.addEventListener('input', () => { renderGenesis(); });
$('nonce-plus').addEventListener('click', () => {
  const n = readNonce();
  nonceInput.value = String(((n === null ? GENESIS.nonce : n) + 1) >>> 0);
  renderGenesis();
});
$('restore').addEventListener('click', () => {
  nonceInput.value = String(GENESIS.nonce);
  headlineInput.value = GENESIS.headline;
  minedNonce = null;
  $('mine-result').hidden = true;
  renderGenesis();
});
$('mine').addEventListener('click', () => {
  const btn = $('mine');
  btn.disabled = true;
  btn.textContent = 'Mining…';
  setTimeout(() => {
    const headline = headlineInput.value;
    const t0 = performance.now();
    const res = mineDemo({ headline, startNonce: 0, zeros: DEMO_ZEROS });
    const ms = Math.max(performance.now() - t0, 0.001);
    btn.disabled = false;
    btn.textContent = 'Mine a 2009-style block';
    if (!res.found) return;
    minedNonce = { nonce: res.nonce, headline };
    nonceInput.value = String(res.nonce);
    $('mine-nonce').textContent = fmt(res.nonce);
    $('mine-tries').textContent = fmt(res.tries);
    $('mine-time').textContent = ms.toFixed(1) + ' ms';
    $('mine-rate').textContent = fmt(Math.round(res.tries / (ms / 1000))) + ' H/s';
    $('mine-hash').innerHTML = colourHash(res.hash);
    $('mine-result').hidden = false;
    renderGenesis();
    const st = $('gen-status');
    st.textContent = 'DEMO TARGET MET';
    st.className = 'status status-demo mono';
    const v = $('gen-verdict');
    v.className = 'verdict demo';
    v.textContent = 'This nonce makes the hash start with 0000, which meets the demo target. It does not meet the real 2009 target' + (headline === GENESIS.headline ? ', and it is not the Genesis nonce.' : '.');
  }, 20);
});

renderGenesis();

// ---------------- Script VM ----------------

let ruleset = '2009';
let machine = null;
let presetId = PRESETS[1].id;

// The Block 170 spend: scriptSig, OP_CODESEPARATOR, and the scriptPubKey of the block 9 output.
const B170 = block170();
const B170_TX = B170.txs[1];
export const BLOCK170_SCRIPT = scriptToText(B170_TX.inputs[0].script.bytes) + ' OP_CODESEPARATOR ' + scriptToText(fromHex(BLOCK9_OUTPUT_SCRIPT));
const BLOCK170_CTX = { txBytes: B170_TX.raw, inputIndex: 0 };
for (const p of PRESETS) if (p.id === 'block170') p.script = BLOCK170_SCRIPT;

const scriptText = $('script-text');

function renderPresets() {
  $('presets').innerHTML = PRESETS.map((p) =>
    '<button type="button" class="preset" data-preset="' + p.id + '" aria-pressed="' + (p.id === presetId) + '">' + esc(p.title) + '</button>').join('');
}

function loadPreset(id) {
  const p = PRESETS.find((x) => x.id === id) || PRESETS[0];
  presetId = p.id;
  scriptText.value = p.script;
  $('preset-summary').textContent = p.summary;
  renderPresets();
  resetMachine();
}

function resetMachine() {
  const ctx = presetId === 'block170' && scriptText.value === BLOCK170_SCRIPT ? BLOCK170_CTX : null;
  machine = createMachine(scriptText.value, ruleset, ctx);
  renderVM();
}

function itemHtml(bytes, pos, isTop) {
  const d = describeItem(bytes);
  const meta = [];
  meta.push(d.size + (d.size === 1 ? ' byte' : ' bytes'));
  if (d.text) meta.push('text <span class="t">"' + esc(d.text.length > 60 ? d.text.slice(0, 60) + '…' : d.text) + '"</span>');
  if (d.num !== null && (!d.text || d.size === 1)) meta.push('number <span class="t">' + d.num.toString() + '</span>');
  const hex = d.hex === '' ? '<span style="color:var(--text-3)">(empty)</span>' : (d.hex.length > 160 ? esc(d.hex.slice(0, 160)) + '… <span style="color:var(--text-3)">(' + d.size + ' bytes)</span>' : esc(d.hex));
  return '<div class="item' + (isTop ? ' top-item' : '') + '"><div class="item-pos mono">' + pos + '</div><div><div class="item-hex mono">' + hex + '</div><div class="item-meta mono">' + meta.join(' · ') + '</div></div></div>';
}

function stackHtml(stack) {
  if (!stack.length) return '<div class="stack-empty">Empty stack</div>';
  let out = '';
  for (let i = stack.length - 1; i >= 0; i--) {
    const depth = stack.length - 1 - i;
    out += itemHtml(stack[i], depth === 0 ? 'top' : '-' + depth, depth === 0);
  }
  return out;
}

const STATUS_LABEL = {
  ready: 'READY', running: 'RUNNING', pass: 'PASS', fail: 'FAIL', capped: 'STOPPED BY LAB CAP', unsupported: 'NOT RUN HERE', parse: 'CANNOT READ SCRIPT',
};

function renderVM() {
  const m = machine;
  $('script-size').textContent = m.bytes.length + (m.bytes.length === 1 ? ' byte' : ' bytes');
  const executed = new Map();
  for (const l of m.log) executed.set(l.index, l);
  $('ops').innerHTML = m.ops.map((op, i) => {
    const l = executed.get(i);
    const cls = ['push'];
    if (l) cls.push('done-op');
    if (l && l.skipped) cls.push('skipped');
    if (i === m.pc - 1 && l) cls.push('current');
    else if (i === m.pc && !m.done) cls.push('next');
    if (ruleset === '2010' && DISABLED_2010.has(op.name)) cls.push('off');
    return '<li class="' + cls.join(' ') + '" data-i="' + i + '">' + esc(op.name) + '</li>';
  }).join('') || '<li>Empty script</li>';

  const st = $('vm-status');
  st.textContent = STATUS_LABEL[m.status] || m.status.toUpperCase();
  st.className = 'vm-status mono ' + (['pass', 'fail', 'capped', 'unsupported'].includes(m.status) ? m.status : (m.status === 'parse' ? 'fail' : ''));
  let reason = m.reason;
  if (m.status === 'ready') reason = 'Press Step to run one opcode, or Run all to finish the script.';
  if (m.status === 'running') {
    const last = m.log[m.log.length - 1];
    reason = 'Ran ' + last.name + '.' + (last.note ? ' ' + last.note : '');
  }
  if (m.status === 'capped' && presetId === 'cat' && /OP_CAT|stack item/.test(m.reason)) {
    reason = m.reason + ' Keep going on paper and the item would keep doubling.';
  }
  $('vm-reason').textContent = reason;
  $('stack').innerHTML = stackHtml(m.stack);
  $('alt-wrap').hidden = m.altstack.length === 0;
  $('altstack').innerHTML = m.altstack.length ? stackHtml(m.altstack) : '';
  const bytes = stackBytes(m.stack);
  $('stack-bytes').textContent = m.stack.length + (m.stack.length === 1 ? ' item · ' : ' items · ') + fmt(bytes) + (bytes === 1 ? ' byte' : ' bytes');
  $('vm-progress').textContent = Math.min(m.pc, m.ops.length) + ' / ' + m.ops.length + ' opcodes';
  $('vm-step').disabled = m.done;
  $('vm-run').disabled = m.done;

  const showGrowth = presetId === 'cat' && m.log.length > 0;
  $('growth').hidden = !showGrowth;
  if (showGrowth) {
    const sizes = [2, ...m.log.map((l) => stackBytes(l.after))];
    const max = Math.max(...sizes, 8192);
    $('bars').innerHTML = sizes.map((s) => {
      const h = Math.max(2, Math.round((s / max) * 80));
      return '<div class="bar' + (s > 4096 ? ' cap' : s >= 1024 ? ' hot' : '') + '" style="height:' + h + 'px" title="' + s + ' bytes"></div>';
    }).join('');
  }
}

$('presets').addEventListener('click', (e) => {
  const b = e.target.closest('[data-preset]');
  if (b) loadPreset(b.dataset.preset);
});
scriptText.addEventListener('input', () => {
  presetId = null;
  $('preset-summary').textContent = 'Custom script.';
  renderPresets();
  resetMachine();
});
$('vm-step').addEventListener('click', () => { step(machine); renderVM(); });
$('vm-run').addEventListener('click', () => { runAll(machine); renderVM(); });
$('vm-reset').addEventListener('click', () => { resetMachine(); });

function setRules(r) {
  ruleset = r;
  for (const b of document.querySelectorAll('.rule')) b.setAttribute('aria-checked', String(b.dataset.rules === r));
  resetMachine();
}
for (const b of document.querySelectorAll('.rule')) {
  b.addEventListener('click', () => setRules(b.dataset.rules));
  b.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      const next = ruleset === '2009' ? '2010' : '2009';
      setRules(next);
      $('rules-' + next).focus();
    }
  });
}

$('opgrid').innerHTML = [...DISABLED_2010].map((n) => '<span>' + n + '</span>').join('');
loadPreset(PRESETS[0].id);

// ---------------- Artifacts tabs ----------------

const tabs = [...document.querySelectorAll('#artifact-tabs [role="tab"]')];
function selectTab(tab) {
  for (const t of tabs) {
    const on = t === tab;
    t.setAttribute('aria-selected', String(on));
    t.tabIndex = on ? 0 : -1;
    $(t.getAttribute('aria-controls')).hidden = !on;
  }
}
tabs.forEach((t, i) => {
  t.addEventListener('click', () => selectTab(t));
  t.addEventListener('keydown', (e) => {
    let j = null;
    if (e.key === 'ArrowRight') j = (i + 1) % tabs.length;
    if (e.key === 'ArrowLeft') j = (i - 1 + tabs.length) % tabs.length;
    if (e.key === 'Home') j = 0;
    if (e.key === 'End') j = tabs.length - 1;
    if (j !== null) { e.preventDefault(); selectTab(tabs[j]); tabs[j].focus(); }
  });
});

// Opcode adder
const APPEND_CHOICES = ['OP_DUP', 'OP_DROP', 'OP_SWAP', 'OP_OVER', 'OP_CAT', 'OP_ADD', 'OP_SUB', 'OP_MUL', 'OP_EQUAL', 'OP_EQUALVERIFY', 'OP_VERIFY', 'OP_RETURN', 'OP_HASH160', 'OP_SHA256', 'OP_HASH256', 'OP_CHECKSIG', 'OP_IF', 'OP_ELSE', 'OP_ENDIF', '0', '1', '2', '3', 'OP_LSHIFT', 'OP_SUBSTR', 'OP_SIZE', 'OP_ROT', 'OP_NIP', 'OP_TUCK', 'OP_CODESEPARATOR'];
$('append-op').innerHTML = APPEND_CHOICES.map((n) => '<option value="' + n + '">' + n + '</option>').join('');
function scriptChanged() {
  presetId = null;
  $('preset-summary').textContent = 'Custom script.';
  renderPresets();
  resetMachine();
}
$('append-btn').addEventListener('click', () => {
  const cur = scriptText.value.trim();
  scriptText.value = (cur ? cur + ' ' : '') + $('append-op').value;
  scriptChanged();
});
$('append-back').addEventListener('click', () => {
  const parts = scriptText.value.trim().split(/[ ]+/).filter(Boolean);
  // keep quoted text together
  const text = scriptText.value.trim();
  const m = text.match(/'[^']*'|0x[0-9a-fA-F]+|[ ]*[^ ']+/g) || [];
  m.pop();
  scriptText.value = m.map((x) => x.trim()).join(' ');
  scriptChanged();
  void parts;
});

document.addEventListener('lab-load-block170', () => {
  loadPreset('block170');
  $('script').scrollIntoView({ behavior: 'smooth', block: 'start' });
});
