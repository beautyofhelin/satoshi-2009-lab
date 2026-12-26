// Genesis byte X-ray, block 170 dissector, and the consensus and money lab.

import { toHex } from './sha256.js';
import { genesisXray, block170Xray, verifyAll } from './xray.js';
import {
  subsidyAt, supplyThrough, totalSupply, formatBtc, eraOf, HALVING_INTERVAL,
  retarget, bitsToTarget, targetHex, TARGET_TIMESPAN, INTERVAL,
} from './consensus.js';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const GROUPS = {
  head: 'Block header',
  tx: 'Transaction',
  in: 'Input',
  script: 'Coinbase data',
  sig: 'Signature',
  out: 'Output value',
  key: 'Public key script',
};
const LEGEND = [
  ['head', 'Header'], ['tx', 'Transaction'], ['in', 'Input'], ['script', 'Coinbase data'],
  ['sig', 'Signature'], ['out', 'Output value'], ['key', 'Key and OP_CHECKSIG'],
];

function setupXray(prefix, data, ids) {
  const dump = $(ids.dump);
  const list = $(ids.fields);
  const detail = $(ids.detail);
  const range = $(ids.range);
  const legend = $(ids.legend);
  const bytes = data.block.bytes;
  const fields = data.fields;
  const owner = new Int16Array(bytes.length).fill(-1);
  fields.forEach((fl, i) => { for (let k = fl.start; k < fl.end; k++) owner[k] = i; });
  let selected = 0;
  let perLine = 16;

  function renderDump() {
    perLine = dump.clientWidth && dump.clientWidth < 470 ? 8 : 16;
    let out = '';
    for (let off = 0; off < bytes.length; off += perLine) {
      let line = '';
      for (let i = off; i < Math.min(off + perLine, bytes.length); i++) {
        const g = fields[owner[i]] ? fields[owner[i]].group : 'tx';
        line += '<span class="xb g-' + g + '" data-b="' + i + '">' + toHex([bytes[i]]) + '</span>';
      }
      out += '<div class="xline"><span class="hex-off">' + off.toString(16).padStart(4, '0') + '</span><span class="xbytes">' + line + '</span></div>';
    }
    dump.innerHTML = out;
    paint();
  }

  function paint() {
    const fl = fields[selected];
    for (const el of dump.querySelectorAll('.xb')) {
      const i = Number(el.dataset.b);
      el.classList.toggle('on', i >= fl.start && i < fl.end);
    }
    for (const el of list.querySelectorAll('[data-f]')) {
      const on = Number(el.dataset.f) === selected;
      el.setAttribute('aria-selected', String(on));
      el.tabIndex = on ? 0 : -1;
    }
  }

  function showDetail() {
    const fl = fields[selected];
    const raw = bytes.slice(fl.start, fl.end);
    const len = fl.end - fl.start;
    range.textContent = 'bytes ' + fl.start + '–' + (fl.end - 1) + ' · ' + len + (len === 1 ? ' byte' : ' bytes');
    const hex = toHex(raw).replace(/(..)/g, '$1 ').trim();
    detail.innerHTML =
      '<div class="xd-group">' + esc(GROUPS[fl.group] || '') + '</div>' +
      '<div class="xd-name">' + esc(fl.name) + '</div>' +
      '<div class="xd-val mono">' + esc(fl.value) + '</div>' +
      (fl.note ? '<p class="xd-note">' + esc(fl.note) + '</p>' : '') +
      '<div class="hash-k">Bytes as stored</div>' +
      '<div class="xd-hex mono">' + esc(hex.length > 600 ? hex.slice(0, 600) + '…' : hex) + '</div>';
  }

  function select(i, scroll) {
    selected = Math.max(0, Math.min(fields.length - 1, i));
    paint();
    showDetail();
    if (scroll) {
      const btn = list.querySelector('[data-f="' + selected + '"]');
      if (btn) {
        const top = btn.offsetTop - list.offsetTop;
        if (top < list.scrollTop || top + btn.offsetHeight > list.scrollTop + list.clientHeight) list.scrollTop = top - 8;
      }
    }
  }

  dump.addEventListener('click', (e) => {
    const b = e.target.closest('.xb');
    if (b) select(owner[Number(b.dataset.b)], true);
  });
  dump.addEventListener('mouseover', (e) => {
    const b = e.target.closest('.xb');
    if (b && matchMedia('(hover: hover)').matches) select(owner[Number(b.dataset.b)], true);
  });
  list.addEventListener('click', (e) => {
    const b = e.target.closest('[data-f]');
    if (b) select(Number(b.dataset.f), false);
  });
  list.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      select(selected + (e.key === 'ArrowDown' ? 1 : -1), true);
      const btn = list.querySelector('[data-f="' + selected + '"]');
      if (btn) btn.focus();
    }
  });

  list.innerHTML = fields.map((fl, i) =>
    '<button type="button" role="option" class="xf g-' + fl.group + '" data-f="' + i + '" aria-selected="false">' +
    '<span class="xf-name">' + esc(fl.name) + '</span><span class="xf-range mono">' + fl.start + '–' + (fl.end - 1) + '</span></button>').join('');
  const used = new Set(fields.map((f) => f.group));
  legend.innerHTML = LEGEND.filter(([g]) => used.has(g)).map(([g, label]) => '<span><i class="sw g-' + g + '"></i>' + label + '</span>').join('');

  renderDump();
  select(0, false);
  let lastW = dump.clientWidth;
  window.addEventListener('resize', () => {
    if (dump.clientWidth !== lastW) { lastW = dump.clientWidth; renderDump(); }
  });
  return { select };
}

function checkHtml(items) {
  return items.map(([label, ok]) => '<span class="chk ' + (ok ? 'ok' : 'bad') + '">' + (ok ? '✓ ' : '✗ ') + esc(label) + '</span>').join('');
}

const V = verifyAll();
setupXray('g', genesisXray(), { dump: 'xray-dump', fields: 'xray-fields', detail: 'xray-detail', range: 'xray-range', legend: 'xray-legend' });
$('xray-checks').innerHTML = checkHtml([
  ['285 bytes', V.genesisSize],
  ['Double SHA-256 of the header = 000000000019d668…8ce26f', V.genesisHash],
  ['Merkle root = 4a5e1e4b…a33b', V.genesisMerkle],
]);

const b170 = block170Xray();
setupXray('b', b170, { dump: 'b170-dump', fields: 'b170-fields', detail: 'b170-detail', range: 'b170-range', legend: 'b170-legend' });
$('b170-checks').innerHTML = checkHtml([
  ['490 bytes', V.block170Size],
  ['Block hash = 00000000d1145790…a2ee', V.block170Hash],
  ['Merkle root matches the header', V.block170Merkle],
  ['Payment txid = f4184fc5…9e16', V.paymentTxid],
]);

$('b170-flow').innerHTML =
  '<div class="flow-box"><div class="flow-k">Spent</div><div class="flow-v mono">50 BTC</div><div class="flow-s">output 0 of the block 9 coinbase</div></div>' +
  '<div class="flow-arrow" aria-hidden="true">→</div>' +
  '<div class="flow-box flow-mid"><div class="flow-k">Block 170 payment</div><div class="flow-v mono">f4184fc5…9e16</div><div class="flow-s">1 input, 2 outputs, fee 0</div></div>' +
  '<div class="flow-arrow" aria-hidden="true">→</div>' +
  '<div class="flow-outs"><div class="flow-box"><div class="flow-k">Output 0</div><div class="flow-v mono">10 BTC</div><div class="flow-s">to a new public key</div></div>' +
  '<div class="flow-box"><div class="flow-k">Output 1, change</div><div class="flow-v mono">40 BTC</div><div class="flow-s">back to the key that was spent</div></div></div>';

$('b170-run').addEventListener('click', () => {
  document.dispatchEvent(new CustomEvent('lab-load-block170'));
});

// ---------------- rewards ----------------

const rwHeight = $('rw-height');
const rwSlider = $('rw-slider');
const RW_CHIPS = [[0, 'Genesis, 0'], [170, 'Block 170'], [209999, '209,999'], [210000, '210,000'], [420000, '420,000'], [6300000, '6,300,000']];
$('rw-chips').innerHTML = RW_CHIPS.map(([h, l]) => '<button type="button" class="chip" data-h="' + h + '">' + l + '</button>').join('');

function renderReward(h) {
  const s = subsidyAt(h);
  const era = eraOf(h);
  const nextHalving = (era + 1) * HALVING_INTERVAL;
  const rows = [
    ['Block height', h.toLocaleString('en-US')],
    ['Halvings so far', era + ' (height / 210,000)'],
    ['Subsidy', formatBtc(s) + ' BTC'],
    ['Subsidy in satoshis', s.toLocaleString('en-US')],
    ['Next halving at height', s === 0n ? 'none, the subsidy is already zero' : nextHalving.toLocaleString('en-US')],
    ['Issued up to this block', formatBtc(supplyThrough(h)) + ' BTC'],
    ['Total that will ever be issued', formatBtc(totalSupply()) + ' BTC'],
  ];
  $('rw-out').innerHTML = rows.map(([k, v]) => '<div><dt>' + k + '</dt><dd class="mono">' + esc(v) + '</dd></div>').join('');
  let eras = '';
  const maxEra = 33;
  for (let e = 0; e <= maxEra; e++) {
    const sub = subsidyAt(e * HALVING_INTERVAL);
    const from = e * HALVING_INTERVAL;
    const to = from + HALVING_INTERVAL - 1;
    eras += '<div class="era' + (e === era ? ' cur' : '') + (sub === 0n ? ' zero' : '') + '"><span class="mono era-n">' + e + '</span><span class="mono era-h">' + from.toLocaleString('en-US') + '–' + to.toLocaleString('en-US') + '</span><span class="mono era-s">' + formatBtc(sub) + '</span></div>';
    if (sub === 0n) break;
  }
  $('rw-eras').innerHTML = '<div class="era era-head"><span>Era</span><span>Heights</span><span>BTC per block</span></div>' + eras;
}

function readHeight() {
  const raw = rwHeight.value.trim().replace(/,/g, '');
  if (!/^\d{1,9}$/.test(raw)) return null;
  return Number(raw);
}

rwHeight.addEventListener('input', () => {
  const h = readHeight();
  rwHeight.classList.toggle('invalid', h === null);
  if (h === null) return;
  rwSlider.value = String(Math.min(h, Number(rwSlider.max)));
  renderReward(h);
});
rwSlider.addEventListener('input', () => {
  rwHeight.value = rwSlider.value;
  rwHeight.classList.remove('invalid');
  renderReward(Number(rwSlider.value));
});
$('rw-chips').addEventListener('click', (e) => {
  const b = e.target.closest('[data-h]');
  if (!b) return;
  rwHeight.value = b.dataset.h;
  rwSlider.value = String(Math.min(Number(b.dataset.h), Number(rwSlider.max)));
  rwHeight.classList.remove('invalid');
  renderReward(Number(b.dataset.h));
});
renderReward(0);

// ---------------- retarget ----------------

const rtDays = $('rt-days');
const rtSlider = $('rt-slider');
const rtBits = $('rt-bits');
$('rt-chips').innerHTML = [[3.5, '3.5 days (4x harder)'], [7, '7 days'], [13.993, '13.99 days'], [14, '14 days'], [28, '28 days'], [56, '56 days (4x easier)']]
  .map(([d, l]) => '<button type="button" class="chip" data-d="' + d + '">' + l + '</button>').join('');

function parseBits(text) {
  const t = text.trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{1,8}$/.test(t)) return null;
  const v = parseInt(t, 16) >>> 0;
  if (bitsToTarget(v) <= 0n) return null;
  return v;
}

function fmtDays(sec) {
  return (sec / 86400).toLocaleString('en-US', { maximumFractionDigits: 3 }) + ' days';
}

function renderRetarget() {
  const days = Number(rtDays.value.trim());
  const bits = parseBits(rtBits.value);
  const daysOk = rtDays.value.trim() !== '' && Number.isFinite(days) && days >= 0 && days <= 3650;
  rtDays.classList.toggle('invalid', !daysOk);
  rtBits.classList.toggle('invalid', bits === null);
  if (!daysOk || bits === null) {
    $('rt-out').innerHTML = '<div><dt>Check the inputs</dt><dd>Enter a time in days, and bits as hex such as 1d00ffff.</dd></div>';
    $('rt-status').textContent = '';
    return;
  }
  const secs = Math.round(days * 86400);
  const r = retarget({ bits, actualTimespan: secs });
  const change = r.oldTarget === 0n ? 0 : Number((r.newTarget * 10000n) / r.oldTarget) / 100;
  const clampText = r.clamp === 'low' ? 'Yes, raised to 3.5 days (two weeks / 4)' : r.clamp === 'high' ? 'Yes, cut to 56 days (two weeks × 4)' : 'No';
  const rows = [
    ['Measured time', fmtDays(r.beforeClamp) + ' (' + r.beforeClamp.toLocaleString('en-US') + ' s)'],
    ['4x clamp applied', clampText],
    ['Time used in the math', fmtDays(r.measured)],
    ['Old bits', '0x' + bits.toString(16).padStart(8, '0')],
    ['Old target', targetHex(r.oldTarget)],
    ['New bits', '0x' + r.newBits.toString(16).padStart(8, '0')],
    ['New target', targetHex(r.newTarget)],
    ['New target as % of old', change.toLocaleString('en-US') + '%'],
  ];
  if (r.capped) rows.push(['Limit', 'Held at the starting target 0x1d00ffff']);
  $('rt-out').innerHTML = rows.map(([k, v]) => '<div><dt>' + k + '</dt><dd class="mono">' + esc(v) + '</dd></div>').join('');
  $('rt-status').textContent = r.newTarget < r.oldTarget ? 'HARDER' : r.newTarget > r.oldTarget ? 'EASIER' : 'UNCHANGED';
  renderCompare(secs, bits);
}

let compareOn = false;
function renderCompare(secs, bits) {
  const box = $('rt-cmp-out');
  box.hidden = !compareOn;
  if (!compareOn) return;
  const as2015 = retarget({ bits, actualTimespan: secs });
  const as2016 = retarget({ bits, actualTimespan: Math.round(secs * INTERVAL / (INTERVAL - 1)) });
  box.innerHTML =
    '<div>As the code measures it, over 2,015 gaps: ' + fmtDays(secs) + ' → bits 0x' + as2015.newBits.toString(16).padStart(8, '0') + '</div>' +
    '<div>Same block pace measured over 2,016 gaps: ' + fmtDays(Math.round(secs * INTERVAL / (INTERVAL - 1))) + ' → bits 0x' + as2016.newBits.toString(16).padStart(8, '0') + '</div>' +
    '<div class="cmp-note">If the measured span is the time across 2,015 gaps, the same pace across 2,016 gaps would take 2,016 / 2,015 as long. The comparison scales the time you entered that way.</div>';
}

rtDays.addEventListener('input', () => {
  const d = Number(rtDays.value);
  if (Number.isFinite(d)) rtSlider.value = String(Math.min(70, Math.max(1, d)));
  renderRetarget();
});
rtSlider.addEventListener('input', () => { rtDays.value = rtSlider.value; renderRetarget(); });
rtBits.addEventListener('input', renderRetarget);
$('rt-chips').addEventListener('click', (e) => {
  const b = e.target.closest('[data-d]');
  if (!b) return;
  rtDays.value = b.dataset.d;
  rtSlider.value = String(Math.min(70, Math.max(1, Number(b.dataset.d))));
  renderRetarget();
});
$('rt-cmp').addEventListener('click', () => {
  compareOn = !compareOn;
  $('rt-cmp').setAttribute('aria-pressed', String(compareOn));
  renderRetarget();
});
renderRetarget();
void TARGET_TIMESPAN;
