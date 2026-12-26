/* ============================================================================
   Shared Calculation & Monetization Kit (window.CalcKit)
   - Pure-JS BigInt NIST P-256 ECDSA + SHA-256 Stateless Report Unlock Verifier
   - Subtle A4 Watermark (Free) vs Clean Vector PDF (50฿ Report / 100฿ 24h Pass)
   - Multi-Item Storage (?item=), Shareable URL (?s=), JSON Export/Import
   - iOS Bottom Sheet / Modal, Scroll-Spy Nav, Checklist & A4 Print Builders
   - Voluntary PromptPay QR Support Card & LINE In-App Browser PDF Helper
   ============================================================================ */
(function(){
'use strict';

const CFG = window.CalcConfig || {};

const INFO_ICON_SVG =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<circle cx="12" cy="12" r="9.5"/>' +
  '<line x1="12" y1="11" x2="12" y2="16.2"/>' +
  '<circle cx="12" cy="7.6" r="0.8" fill="currentColor"/>' +
  '</svg>';

/* ============================================================================
   1. Pure-JS SHA-256 & NIST P-256 ECDSA Signature Verifier (Zero Dependencies)
   Works identically on https://, http://localhost, and offline file://
   ============================================================================ */
const SHA256_K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
]);

function sha256Bytes(asciiStr){
  const bytes = new TextEncoder().encode(asciiStr);
  const bitLen = bytes.length * 8;
  const padLen = ((bytes.length + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(padLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 4, bitLen >>> 0, false);
  dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < padLen; off += 64){
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++){
      const s0 = ((w[i-15] >>> 7) | (w[i-15] << 25)) ^ ((w[i-15] >>> 18) | (w[i-15] << 14)) ^ (w[i-15] >>> 3);
      const s1 = ((w[i-2] >>> 17) | (w[i-2] << 15)) ^ ((w[i-2] >>> 19) | (w[i-2] << 13)) ^ (w[i-2] >>> 10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++){
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ ((~e) & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  [h0,h1,h2,h3,h4,h5,h6,h7].forEach(function(v, idx){ odv.setUint32(idx * 4, v, false); });
  return out;
}

const P256_P  = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_N  = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_A  = P256_P - 3n;
const P256_GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
const P256_GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;
const PUB_QX  = 0xd8ff7d2a296691679c80a98c4ea7e5ae07ba4e39de7bcc655424e84cebf8c6b8n;
const PUB_QY  = 0x631e913d825d4de93419ddad22535225b0f6e12beee7dc9d56fdfae7c7d7d48cn;

function modP(a, m){ const r = a % m; return r >= 0n ? r : r + m; }

function modInv(a, m){
  let t = 0n, newT = 1n, r = m, newR = modP(a, m);
  while (newR !== 0n){
    const q = r / newR;
    const tmpT = t - q * newT; t = newT; newT = tmpT;
    const tmpR = r - q * newR; r = newR; newR = tmpR;
  }
  return r > 1n ? 0n : modP(t, m);
}

function ecAdd(P, Q){
  if (!P) return Q;
  if (!Q) return P;
  const x1 = P[0], y1 = P[1], x2 = Q[0], y2 = Q[1];
  if (x1 === x2){
    if (modP(y1 + y2, P256_P) === 0n) return null;
    const lam = modP((3n * x1 * x1 + P256_A) * modInv(2n * y1, P256_P), P256_P);
    const x3 = modP(lam * lam - 2n * x1, P256_P);
    const y3 = modP(lam * (x1 - x3) - y1, P256_P);
    return [x3, y3];
  }
  const lam = modP((y2 - y1) * modInv(x2 - x1, P256_P), P256_P);
  const x3 = modP(lam * lam - x1 - x2, P256_P);
  const y3 = modP(lam * (x1 - x3) - y1, P256_P);
  return [x3, y3];
}

function ecMul(k, P){
  let R = null, A = P, n = k;
  while (n > 0n){
    if (n & 1n) R = ecAdd(R, A);
    A = ecAdd(A, A);
    n >>= 1n;
  }
  return R;
}

function bytesToBigInt(u8){
  let v = 0n;
  for (let i = 0; i < u8.length; i++) v = (v << 8n) | BigInt(u8[i]);
  return v;
}

function b64UrlToBytes(s){
  try {
    const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch (e){
    return null;
  }
}

function verifyP256Signature(msgAscii, sigB64Url){
  const sig = b64UrlToBytes(sigB64Url);
  if (!sig || sig.length !== 64) return false;
  const r = bytesToBigInt(sig.subarray(0, 32));
  const s = bytesToBigInt(sig.subarray(32, 64));
  if (r <= 0n || r >= P256_N || s <= 0n || s >= P256_N) return false;
  const z = bytesToBigInt(sha256Bytes(msgAscii));
  const w = modInv(s, P256_N);
  if (w === 0n) return false;
  const u1 = modP(z * w, P256_N);
  const u2 = modP(r * w, P256_N);
  const pt = ecAdd(ecMul(u1, [P256_GX, P256_GY]), ecMul(u2, [PUB_QX, PUB_QY]));
  if (!pt) return false;
  return modP(pt[0], P256_N) === r;
}

/* ============================================================================
   2. Report Reference Code (#XXXX) & Unlock Token Storage
   ============================================================================ */
function generate4DigitRef(seedStr){
  if (seedStr){
    const h = sha256Bytes(String(seedStr));
    const num = ((h[0] << 8) | h[1]) % 9000 + 1000;
    return String(num);
  }
  return String(Math.floor(1000 + Math.random() * 9000));
}

function getOrCreateReportRef(storageKey, metaObj){
  if (metaObj && /^\d{4}$/.test(String(metaObj.rid || ''))){
    return String(metaObj.rid);
  }
  const key = 'calc_rid_' + storageKey;
  try {
    const saved = localStorage.getItem(key);
    if (saved && /^\d{4}$/.test(saved)){
      if (metaObj) metaObj.rid = saved;
      return saved;
    }
  } catch (e){}
  const fresh = generate4DigitRef(storageKey + ':' + Date.now() + ':' + Math.random());
  try { localStorage.setItem(key, fresh); } catch (e){}
  if (metaObj) metaObj.rid = fresh;
  return fresh;
}

function getUnlockStatus(ref4){
  const nowMin = Math.floor(Date.now() / 60000);
  // 1) Check 24-Hour All-Tools Pass
  try {
    const dp = localStorage.getItem('calc_unlock_daypass_v1');
    if (dp){
      const parts = dp.trim().split('.');
      if (parts.length === 3 && parts[0] === 'CD1'){
        const expMin = Number(parts[1]);
        if (Number.isFinite(expMin) && nowMin <= expMin && verifyP256Signature('D1:' + parts[1], parts[2])){
          return { unlocked: true, mode: 'daypass', expMin: expMin, remainMin: expMin - nowMin };
        }
      }
    }
  } catch (e){}

  // 2) Check Single-Report Unlock for this ref4
  if (ref4 && /^\d{4}$/.test(String(ref4))){
    try {
      const tk = localStorage.getItem('calc_unlock_r_' + ref4);
      if (tk){
        const parts = tk.trim().split('.');
        if (parts.length === 3 && parts[0] === 'CR1' && parts[1] === String(ref4)){
          if (verifyP256Signature('R1:' + ref4, parts[2])){
            return { unlocked: true, mode: 'report', ref4: String(ref4) };
          }
        }
      }
    } catch (e){}
  }
  return { unlocked: false, mode: null };
}

function verifyAndSaveUnlockToken(rawToken, currentRef4){
  const clean = String(rawToken || '').trim().replace(/\s+/g, '');
  if (!clean) return { ok: false, msg: 'กรุณาวางรหัสปลดล็อกที่ได้รับทาง LINE' };
  const parts = clean.split('.');
  if (parts.length !== 3){
    return { ok: false, msg: 'รูปแบบรหัสไม่ถูกต้อง (รหัสต้องขึ้นต้นด้วย CR1. หรือ CD1.)' };
  }
  if (parts[0] === 'CR1'){
    const tokRef = parts[1];
    if (!/^\d{4}$/.test(tokRef)){
      return { ok: false, msg: 'รหัสอ้างอิงรายงานในรหัสปลดล็อกไม่ถูกต้อง' };
    }
    if (currentRef4 && String(currentRef4) !== tokRef){
      return { ok: false, msg: 'รหัสนี้เป็นของรายงาน #' + tokRef + ' (รายงานปัจจุบันคือ #' + currentRef4 + ')' };
    }
    if (!verifyP256Signature('R1:' + tokRef, parts[2])){
      return { ok: false, msg: 'รหัสปลดล็อกไม่ถูกต้อง กรุณาตรวจสอบว่าคัดลอกมาครบทุกตัวอักษร' };
    }
    try { localStorage.setItem('calc_unlock_r_' + tokRef, clean); } catch (e){}
    return { ok: true, mode: 'report', msg: 'ปลดล็อกรายงาน #' + tokRef + ' สำเร็จ! พิมพ์และดาวน์โหลดซ้ำได้ตลอด' };
  }
  if (parts[0] === 'CD1'){
    const expMin = Number(parts[1]);
    const nowMin = Math.floor(Date.now() / 60000);
    if (!Number.isFinite(expMin) || !verifyP256Signature('D1:' + parts[1], parts[2])){
      return { ok: false, msg: 'รหัสเหมาวันไม่ถูกต้อง กรุณาตรวจสอบว่าคัดลอกมาครบทุกตัวอักษร' };
    }
    if (nowMin > expMin){
      return { ok: false, msg: 'รหัสปลดล็อก 24 ชั่วโมงนี้หมดอายุแล้ว' };
    }
    try { localStorage.setItem('calc_unlock_daypass_v1', clean); } catch (e){}
    const hrs = Math.max(1, Math.round((expMin - nowMin) / 60));
    return { ok: true, mode: 'daypass', msg: 'ปลดล็อกทุกหมวดสำเร็จ! พิมพ์ไร้ลายน้ำได้ไม่จำกัดอีกประมาณ ' + hrs + ' ชั่วโมง' };
  }
  return { ok: false, msg: 'ไม่รู้จักประเภทรหัสปลดล็อกนี้' };
}

/* ============================================================================
   3. Formatting, Escaping & Watermark DOM Helpers
   ============================================================================ */
function esc(s){
  return String(s === null || s === undefined ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function isNum(v){
  return typeof v === 'number' && Number.isFinite(v);
}

function fmt(x, d){
  if (!isNum(x)) return '–';
  const dec = (d === undefined) ? 2 : d;
  return x.toLocaleString('en-US', { minimumFractionDigits: dec, maximumFractionDigits: dec });
}

function fmtInt(x){
  if (!isNum(x)) return '–';
  return Math.round(x).toLocaleString('en-US');
}

function fmtClean(x, d){
  if (!isNum(x)) return '–';
  const dec = (d === undefined) ? 2 : d;
  return Number(x.toFixed(dec)).toLocaleString('en-US', { maximumFractionDigits: dec });
}

function formatReportDate(val){
  if (!val) return '';
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(val).trim());
  if (!m) return String(val);
  const y = Number(m[1]) + 543;
  const months = ['ม.ค.','ก.พ.','มี.ค.','เม.ย.','พ.ค.','มิ.ย.','ก.ค.','ส.ค.','ก.ย.','ต.ค.','พ.ย.','ธ.ค.'];
  const mo = months[Number(m[2]) - 1] || m[2];
  return Number(m[3]) + ' ' + mo + ' ' + y;
}

function isLineInAppBrowser(){
  return /Line\//i.test(navigator.userAgent || '');
}

function buildWatermarkHTML(cls){
  const main = esc(CFG.watermarkMain || 'เอกสารตรวจสอบเบื้องต้น (รุ่นใช้งานฟรี)');
  const sub  = esc(CFG.watermarkSub || 'คำนวณฟรีที่ phonekomkrit.github.io/calc');
  if (cls === 'print'){
    return '<div class="wm-txt">' + main + '<small>' + sub + '</small></div>' +
           '<div class="wm-txt">' + main + '<small>' + sub + '</small></div>' +
           '<div class="wm-txt">' + main + '<small>' + sub + '</small></div>';
  }
  return '<div class="a4-watermark" aria-hidden="true">' +
    '<div class="a4-watermark-item">' + main + '<small>' + sub + '</small></div>' +
    '<div class="a4-watermark-item">' + main + '<small>' + sub + '</small></div>' +
    '<div class="a4-watermark-item">' + main + '<small>' + sub + '</small></div>' +
  '</div>';
}

function ensurePrintWatermarkEl(){
  let el = document.getElementById('ckPrintWatermark');
  if (!el){
    el = document.createElement('div');
    el.id = 'ckPrintWatermark';
    el.className = 'print-watermark';
    el.setAttribute('aria-hidden', 'true');
    el.innerHTML = buildWatermarkHTML('print');
    document.body.appendChild(el);
  }
  return el;
}

function syncDocumentUnlockClass(ref4){
  ensurePrintWatermarkEl();
  const st = getUnlockStatus(ref4);
  document.body.classList.toggle('report-unlocked', st.unlocked);
  const a4 = document.getElementById('a4Sheet');
  if (a4) a4.classList.toggle('unlocked', st.unlocked);
  return st;
}

/* ============================================================================
   4. Checklist & A4 White Calculation Table Builders
   ============================================================================ */
function badgeHTML(type, text, extraCls){
  const cls = 'badge ' + (type || 'info') + (extraCls ? (' ' + extraCls) : '');
  return '<span class="' + cls + '">' + esc(text) + '</span>';
}

function makeCheckItem(code, name, val, unit, stateType, stateLabel, formula, sub, refStd, key){
  return {
    code: code,
    name: name,
    val: val,
    unit: unit || '–',
    stateType: stateType || 'info',
    stateLabel: stateLabel || '',
    formula: formula || '',
    sub: sub || '',
    aci: refStd || '',
    key: key || code
  };
}

function summarizeCheckItems(items){
  let nFail = 0, nWarn = 0, nPass = 0;
  items.forEach(function(it){
    if (it.stateType === 'fail') nFail++;
    else if (it.stateType === 'warn') nWarn++;
    else if (it.stateType === 'pass') nPass++;
  });
  let badgeHtml = '';
  if (nFail > 0) badgeHtml = badgeHTML('fail', '✕ ไม่ผ่าน ' + nFail + ' ข้อ');
  else if (nWarn > 0) badgeHtml = badgeHTML('warn', '⚠ ตรวจเพิ่ม ' + nWarn + ' ข้อ');
  else if (nPass > 0) badgeHtml = badgeHTML('pass', '✓ ผ่านครบ ' + nPass + ' ข้อ');
  return { nFail: nFail, nWarn: nWarn, nPass: nPass, badgeHtml: badgeHtml };
}

function buildCheckListHTML(items, expandedSet){
  if (!items || !items.length) return '';
  let html = '<div class="chk-list">';
  items.forEach(function(it){
    const isOpen = expandedSet ? expandedSet.has(it.key) : false;
    const stCls = it.stateType === 'fail' ? ' is-fail' : (it.stateType === 'warn' ? ' is-warn' : '');
    let bTxt = it.stateLabel;
    if (it.stateType === 'info' && (!bTxt || /^ℹ(\s*ข้อมูล)?$/.test(String(bTxt).trim()))){
      bTxt = '';
    } else if (!bTxt){
      if (it.stateType === 'pass') bTxt = '✓ ผ่าน';
      else if (it.stateType === 'fail') bTxt = '✕ ไม่ผ่าน';
      else if (it.stateType === 'warn') bTxt = '⚠ ตรวจเพิ่ม';
      else bTxt = '';
    }
    const unitHtml = (it.unit && it.unit !== '–') ? ('<span class="chk-unit">' + esc(it.unit) + '</span>') : '';
    html += '<div class="chk-item' + stCls + (isOpen ? ' open' : '') + '" data-step-key="' + esc(it.key) + '" id="step-' + esc(it.code) + '">' +
      '<button type="button" class="chk-btn" aria-expanded="' + (isOpen ? 'true' : 'false') + '">' +
        '<span class="chk-title-wrap">' +
          '<span class="chk-code">' + esc(it.code) + '</span>' +
          '<span class="chk-name">' + esc(it.name) + '</span>' +
        '</span>' +
        '<span class="chk-metrics">' +
          '<span class="chk-val">' + esc(it.val) + unitHtml + '</span>' +
          '<span class="chk-right">' +
            (bTxt ? badgeHTML(it.stateType, bTxt) : '') +
            '<svg class="chk-chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg>' +
          '</span>' +
        '</span>' +
      '</button>' +
      '<div class="chk-detail">' +
        '<dl class="chk-dl">' +
          (it.formula ? ('<dt>สูตร</dt><dd class="fm">' + esc(it.formula) + '</dd>') : '') +
          (it.sub ? ('<dt>แทนค่า</dt><dd class="fm">' + esc(it.sub) + ' = <b>' + esc(it.val) + ((it.unit && it.unit !== '–') ? (' ' + esc(it.unit)) : '') + '</b></dd>') : '') +
          (it.aci ? ('<dt>อ้างอิง</dt><dd>' + esc(it.aci) + '</dd>') : '') +
        '</dl>' +
      '</div>' +
    '</div>';
  });
  html += '</div>';
  return html;
}

function buildPrintSingleTableHTML(items){
  if (!items || !items.length) return '';
  let html = '<table class="pchk is-single"><thead><tr>' +
    '<th class="c col-no">ข้อ</th>' +
    '<th class="col-name">รายการคำนวณ / เกณฑ์ตรวจสอบ</th>' +
    '<th class="col-fm">สูตรและการแทนค่า (อ้างอิงมาตรฐาน)</th>' +
    '<th class="r col-val">ค่าที่ได้</th>' +
    '<th class="c col-unit">หน่วย</th>' +
    '<th class="c col-res">ผลตรวจ</th>' +
  '</tr></thead><tbody>';

  items.forEach(function(it){
    let resHtml = '<span class="dash">–</span>';
    if (it.stateType === 'pass') resHtml = '<span class="pchk-res pass">' + esc(it.stateLabel || '✓ ผ่าน') + '</span>';
    else if (it.stateType === 'fail') resHtml = '<span class="pchk-res fail">' + esc(it.stateLabel || '✕ ไม่ผ่าน') + '</span>';
    else if (it.stateType === 'warn') resHtml = '<span class="pchk-res warn">' + esc(it.stateLabel || '⚠ ตรวจเพิ่ม') + '</span>';
    else if (it.stateLabel && it.stateLabel !== 'ℹ') resHtml = '<span>' + esc(it.stateLabel) + '</span>';

    let fmParts = [];
    if (it.formula) fmParts.push(esc(it.formula));
    if (it.sub) fmParts.push('= ' + esc(it.sub));
    const aciHtml = it.aci ? ('<span class="pchk-aci">[' + esc(it.aci) + ']</span>') : '';

    html += '<tr>' +
      '<td class="c">' + esc(it.code) + '</td>' +
      '<td>' + esc(it.name) + '</td>' +
      '<td><div class="pchk-fm">' + (fmParts.join('<br>') || '–') + '</div>' + aciHtml + '</td>' +
      '<td class="r val">' + esc(it.val) + '</td>' +
      '<td class="c">' + esc(it.unit || '–') + '</td>' +
      '<td class="c">' + resHtml + '</td>' +
    '</tr>';
  });
  html += '</tbody></table>';
  return html;
}

function renderCheckList(containerId, badgeContainerId, items, printContainerId, expandedSet){
  const wrap = document.getElementById(containerId);
  const bWrap = badgeContainerId ? document.getElementById(badgeContainerId) : null;
  const prWrap = printContainerId ? document.getElementById(printContainerId) : null;
  const sum = summarizeCheckItems(items);
  if (bWrap) bWrap.innerHTML = sum.badgeHtml;
  if (prWrap) prWrap.innerHTML = buildPrintSingleTableHTML(items);
  if (!wrap) return sum;

  wrap.innerHTML = buildCheckListHTML(items, expandedSet);
  wrap.querySelectorAll('.chk-btn').forEach(function(btn){
    btn.addEventListener('click', function(){
      const itemEl = btn.closest('.chk-item');
      if (!itemEl) return;
      const key = itemEl.dataset.stepKey;
      const willOpen = !itemEl.classList.contains('open');
      itemEl.classList.toggle('open', willOpen);
      btn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
      if (expandedSet){
        if (willOpen) expandedSet.add(key);
        else expandedSet.delete(key);
      }
    });
  });
  return sum;
}

function buildVerdictHTML(cls, heroTitle, subLine){
  const extra = (cls === 'bad' || cls === 'fail') ? 'bad' : (cls === 'warn' ? 'warn' : '');
  return '<div class="verdict-hero ' + extra + '">' +
    '<div class="verdict-main">' + esc(heroTitle) + '</div>' +
    (subLine ? ('<div class="verdict-crit">' + esc(subLine) + '</div>') : '') +
  '</div>';
}

/* Strict Legal Safety: Printed A4 header & signature NEVER contain creator's name or ภย.87843 */
function buildPrintDocHeaderHTML(opts){
  const meta = opts.meta || {};
  const dateTxt = formatReportDate(meta.date);
  const itemSuffix = opts.itemName ? (' — ' + opts.itemName) : '';
  return '<div class="print-doc-hdr">' +
      '<h1>' + esc(opts.title + itemSuffix) + '</h1>' +
      '<span class="std">' + esc(opts.subtitle || '') + '</span>' +
    '</div>' +
    '<div class="print-meta">' +
      '<div class="full"><b>ชื่อโครงการ:</b> ' + esc(meta.proj || '................................................................................') + '</div>' +
      '<div><b>ผู้คำนวณ:</b> ' + esc(meta.by || '................................................') + '</div>' +
      '<div><b>เลขใบอนุญาต:</b> ' + esc(meta.lic || '................................................') + '</div>' +
      '<div><b>วันที่:</b> ' + esc(dateTxt || '................................................') + '</div>' +
      '<div><b>มาตรฐานอ้างอิง:</b> ' + esc(opts.standard || '–') + '</div>' +
    '</div>' +
    '<div class="warn-callout"><div><b>ข้อควรระวัง:</b> เครื่องมือช่วยตรวจสอบเบื้องต้น ต้องให้วิศวกรผู้มีใบอนุญาตตามระดับที่กฎหมายกำหนดตรวจสอบและรับรองก่อนนำไปใช้งานจริง</div></div>';
}

function buildPrintSignHTML(meta){
  const m = meta || {};
  const dateTxt = formatReportDate(m.date);
  return '<div class="print-sign"><div>' +
    '<div class="sl"></div>' +
    '<div>( ' + esc(m.by || '............................................') + ' )</div>' +
    '<div>วิศวกรผู้คำนวณ / ผู้ตรวจสอบ</div>' +
    '<div>เลขใบอนุญาต ' + esc(m.lic || '........................') + '</div>' +
    '<div>วันที่ ' + esc(dateTxt || '........................') + '</div>' +
  '</div></div>' +
  '<div class="print-legal-foot">' + esc(CFG.pdfDisclaimer || '') + '</div>';
}

/* ============================================================================
   5. QR Lightbox & Unlock Modal UI (50฿ Single Report / 100฿ 24-Hour All Tools)
   ============================================================================ */
function openQrZoom(src){
  const ov = document.createElement('div');
  ov.className = 'ck-qr-zoom noprint';
  ov.setAttribute('role', 'dialog');
  ov.setAttribute('aria-label', 'ขยายรูป PromptPay QR Code');
  ov.innerHTML = '<img src="' + esc(src) + '" alt="PromptPay QR Code">';
  ov.addEventListener('click', function(){ ov.remove(); });
  document.body.appendChild(ov);
}

function buildUnlockModalHTML(ref4, toolTitle, qrSrc){
  const st = getUnlockStatus(ref4);
  const p1 = CFG.priceSingleReport || 50;
  const p2 = CFG.priceDayPass || 100;
  const lineId = CFG.lineId || '@calc_civil';
  const lineUrl = CFG.lineUrl || '';
  const acct = CFG.promptPayAccountName || 'นาย คมกฤช พัฒนาวงศ์ธรรม';
  const hrs  = CFG.serviceHours || '08:30–22:00 น.';

  if (st.unlocked){
    const desc = st.mode === 'daypass'
      ? ('ปลดล็อกแบบเหมาทุกหมวด 24 ชม. แล้ว (เหลือเวลาประมาณ ' + Math.max(1, Math.ceil(st.remainMin / 60)) + ' ชม.)')
      : ('รายงานรหัส #' + esc(ref4) + ' ปลดล็อกลายน้ำเรียบร้อยแล้ว สามารถแก้ไขตัวเลขและกดพิมพ์ซ้ำได้ตลอด');
    return '<div class="unlock-box">' +
      '<div class="verdict-hero"><div class="verdict-main">✓ รายงานนี้ปลดล็อกไร้ลายน้ำแล้ว</div><div class="verdict-crit">' + esc(desc) + '</div></div>' +
      '<p class="sec-sub">กดปุ่ม "พิมพ์ / บันทึก PDF" บนหน้าตัวอย่างรายงานเพื่อบันทึกไฟล์ PDF สะอาดไร้ลายน้ำได้ทันที</p>' +
    '</div>';
  }

  return '<div class="unlock-box">' +
    '<p class="sec-sub" style="margin:0">คุณสามารถพิมพ์ PDF แบบมีลายน้ำจางได้ฟรีทันที หรือสนับสนุนค่าจัดรูปแบบเอกสารเพื่อ <b>นำลายน้ำออกถาวรสำหรับรายงานนี้</b>:</p>' +
    '<div class="unlock-tier-grid">' +
      '<div class="unlock-tier hl">' +
        '<b>' + esc(p1) + ' บาท / รายงานนี้</b>' +
        '<span>ปลดล็อกรายงาน #' + esc(ref4) + ' แก้ตัวเลขและดาวน์โหลดซ้ำได้ตลอด</span>' +
      '</div>' +
      '<div class="unlock-tier">' +
        '<b>' + esc(p2) + ' บาท / เหมา 24 ชม.</b>' +
        '<span>ปลดล็อกพิมพ์ไร้ลายน้ำได้ทุกหมวดไม่จำกัดจำนวนชิ้นงานตลอด 24 ชม.</span>' +
      '</div>' +
    '</div>' +
    '<div class="unlock-ref-box">' +
      '<div><div style="font-size:0.78rem;color:var(--mute);font-weight:700">รหัสอ้างอิงรายงานของคุณ</div><div class="unlock-ref-code">#' + esc(ref4) + '</div></div>' +
      '<button type="button" class="btn-ios tinted" id="ckCopyLineMsgBtn">คัดลอกข้อความแจ้งโอน</button>' +
    '</div>' +
    '<div class="unlock-qr-wrap">' +
      '<img src="' + esc(qrSrc) + '" alt="PromptPay QR Code" id="ckUnlockQrImg" style="cursor:zoom-in" title="แตะเพื่อขยาย QR">' +
      '<small>พร้อมเพย์: ' + esc(acct) + '</small>' +
    '</div>' +
    '<div style="font-size:0.8125rem;color:var(--ink-2);line-height:1.5">' +
      '<b>วิธีรับรหัสปลดล็อก:</b> แจ้งสลิปโอนเงินพร้อมรหัส <b>#' + esc(ref4) + '</b> (ระบุ 50฿ รายชิ้น หรือ 100฿ เหมา 24 ชม.) ไปที่ LINE <b>' + esc(lineId) + '</b>' +
      (lineUrl ? (' · <a href="' + esc(lineUrl) + '" target="_blank" rel="noopener" style="color:var(--accent);font-weight:700">กดเปิด LINE OA ที่นี่</a>') : '') +
      '<div style="color:var(--mute);font-size:0.76rem;margin-top:3px">' + esc(hrs) + '</div>' +
    '</div>' +
    '<div style="border-top:1px solid var(--line-soft);padding-top:10px">' +
      '<label for="ckUnlockTokenIn" style="display:block;font-size:0.85rem;font-weight:700;margin-bottom:6px">มีรหัสปลดล็อกแล้ว? วางรหัสที่นี่:</label>' +
      '<div class="unlock-input-row">' +
        '<input id="ckUnlockTokenIn" type="text" autocomplete="off" spellcheck="false" placeholder="เช่น CR1.' + esc(ref4) + '.... หรือ CD1....">' +
        '<button type="button" class="btn-ios primary" id="ckApplyTokenBtn">ปลดล็อก</button>' +
      '</div>' +
      '<div class="ck-status-note" id="ckUnlockFeedback" role="status" aria-live="polite"></div>' +
    '</div>' +
    '<p style="margin:0;font-size:0.74rem;color:var(--mute);line-height:1.4">หมายเหตุ: ค่าบริการนี้เป็นค่าจัดรูปแบบเอกสาร PDF ไร้ลายน้ำจากซอฟต์แวร์เท่านั้น มิใช่การตรวจสอบหรือรับรองทางวิศวกรรมโดยผู้พัฒนา</p>' +
  '</div>';
}

function bindUnlockModalEvents(containerEl, ref4, toolTitle, qrSrc, onUnlocked){
  const qrImg = containerEl.querySelector('#ckUnlockQrImg');
  if (qrImg) qrImg.addEventListener('click', function(){ openQrZoom(qrSrc); });

  const copyBtn = containerEl.querySelector('#ckCopyLineMsgBtn');
  const fb = containerEl.querySelector('#ckUnlockFeedback');
  if (copyBtn){
    copyBtn.addEventListener('click', function(){
      const msg = 'แจ้งโอนปลดล็อก PDF ไร้ลายน้ำ\nหมวด: ' + (toolTitle || 'รายการคำนวณ') + '\nรหัสอ้างอิง: #' + ref4 + '\n(แนบสลิป 50฿ รายชิ้น หรือ 100฿ เหมา 24 ชม.)';
      if (navigator.clipboard && navigator.clipboard.writeText){
        navigator.clipboard.writeText(msg).then(function(){
          copyBtn.textContent = '✓ คัดลอกแล้ว';
          setTimeout(function(){ copyBtn.textContent = 'คัดลอกข้อความแจ้งโอน'; }, 2200);
        }).catch(function(){});
      }
    });
  }

  const inEl = containerEl.querySelector('#ckUnlockTokenIn');
  const applyBtn = containerEl.querySelector('#ckApplyTokenBtn');
  if (applyBtn && inEl){
    const doVerify = function(){
      const res = verifyAndSaveUnlockToken(inEl.value, ref4);
      if (fb){
        fb.textContent = res.msg;
        fb.className = 'ck-status-note ' + (res.ok ? 'ok' : 'err');
      }
      if (res.ok){
        syncDocumentUnlockClass(ref4);
        if (typeof onUnlocked === 'function') onUnlocked(res);
      }
    };
    applyBtn.addEventListener('click', doVerify);
    inEl.addEventListener('keydown', function(e){
      if (e.key === 'Enter'){ e.preventDefault(); doVerify(); }
    });
  }
}

/* ============================================================================
   6. URL State Compression (?s=) & JSON File Export/Import Helpers
   ============================================================================ */
function encodeSharePayload(obj){
  try {
    const json = JSON.stringify(obj);
    const bytes = new TextEncoder().encode(json);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  } catch (e){
    return '';
  }
}

function decodeSharePayload(str){
  try {
    if (!str) return null;
    const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch (e){
    return null;
  }
}

function downloadJsonFile(filename, dataObj){
  const blob = new Blob([JSON.stringify(dataObj, null, 2)], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(function(){ URL.revokeObjectURL(url); a.remove(); }, 2000);
}

/* ============================================================================
   7. Footer Cards: Share Link + Save/Load JSON + Voluntary QR Coffee Support
   ============================================================================ */
function renderFooterCards(containerEl, opts){
  if (!containerEl) return;
  const qrSrc = opts.qrSrc || CFG.qrRelPath || '../shared/qr.jpg';
  const author = CFG.authorName || 'คมกฤช พัฒนาวงศ์ธรรม';
  const cred   = CFG.authorCred || 'Intania 101 · ภย.87843';

  containerEl.className = 'ck-footer-stack noprint';
  containerEl.innerHTML =
    '<div class="ios-card ios-pad">' +
      '<div class="sec-hdr" style="margin-bottom:8px"><div><h3 style="margin:0;font-size:1.05rem">สร้างไฟล์และส่งต่องานคำนวณ</h3><p class="sec-sub">ส่งลิงก์ให้ผู้รับเปิดดู/แก้ไขต่อได้ทันที หรือบันทึกเป็นไฟล์ .json เก็บเข้าโฟลเดอร์โครงการ</p></div></div>' +
      '<div class="ck-tool-bar">' +
        '<button type="button" class="btn-ios primary" id="ckBtnCopyShare">🔗 คัดลอกลิงก์ส่งต่อ</button>' +
        '<button type="button" class="btn-ios tinted" id="ckBtnSaveJson">💾 บันทึกไฟล์ .json</button>' +
        '<button type="button" class="btn-ios tinted" id="ckBtnLoadJson">📂 เปิดไฟล์ .json</button>' +
        '<input type="file" id="ckFileJsonIn" accept=".json,application/json" style="display:none">' +
      '</div>' +
      '<input type="text" class="ck-share-url" id="ckShareUrlOut" readonly aria-label="ลิงก์สำหรับแชร์ค่าที่กรอก" placeholder="กดปุ่มคัดลอกลิงก์ส่งต่อ เพื่อสร้างลิงก์...">' +
      '<p class="ck-status-note" id="ckShareStatus" role="status" aria-live="polite"></p>' +
    '</div>' +
    '<div class="ios-card ios-pad">' +
      '<div class="ck-support-flex">' +
        '<img class="ck-qr-thumb" id="ckSupportQrImg" src="' + esc(qrSrc) + '" alt="QR สนับสนุนโครงการ (แตะเพื่อขยาย)" title="แตะเพื่อขยาย QR" onerror="this.style.display=\'none\'">' +
        '<div class="ck-support-copy">' +
          '<h3>สนับสนุนโครงการพัฒนาเครื่องมือวิศวกรรมฟรี</h3>' +
          '<p>เครื่องมือคำนวณเปิดให้ใช้งานและตรวจสอบสูตรได้ฟรีทั้งหมด หากเครื่องมือนี้ช่วยประหยัดเวลาทำงาน สามารถสแกน QR สนับสนุนค่ากาแฟผู้พัฒนาตามอัธยาศัยครับ ขอบคุณครับ</p>' +
          '<p class="ck-legal-mini">ผู้พัฒนาซอฟต์แวร์: <b>' + esc(author) + '</b> (' + esc(cred) + ') · ข้อมูลทั้งหมดบันทึกเฉพาะในเบราว์เซอร์ของคุณ ไม่ส่งขึ้นเซิร์ฟเวอร์</p>' +
        '</div>' +
      '</div>' +
    '</div>';

  const qrEl = containerEl.querySelector('#ckSupportQrImg');
  if (qrEl) qrEl.addEventListener('click', function(){ openQrZoom(qrSrc); });

  const urlOut = containerEl.querySelector('#ckShareUrlOut');
  const stEl   = containerEl.querySelector('#ckShareStatus');

  containerEl.querySelector('#ckBtnCopyShare').addEventListener('click', function(){
    const payload = opts.getPayload();
    const code = encodeSharePayload(payload);
    const u = new URL(location.href);
    u.searchParams.set('s', code);
    u.hash = '';
    const fullUrl = u.toString();
    urlOut.value = fullUrl;
    urlOut.select();
    if (navigator.clipboard && navigator.clipboard.writeText){
      navigator.clipboard.writeText(fullUrl).then(function(){
        stEl.textContent = '✓ คัดลอกลิงก์แล้ว ส่งต่อใน LINE หรืออีเมลได้ทันที (ผู้รับแก้ไขได้โดยไม่กระทบต้นฉบับของคุณ)';
        stEl.className = 'ck-status-note ok';
      }).catch(function(){
        stEl.textContent = 'สร้างลิงก์แล้ว กรุณากดคัดลอกจากช่องด้านบน';
        stEl.className = 'ck-status-note';
      });
    } else {
      stEl.textContent = 'สร้างลิงก์แล้ว กรุณากดคัดลอกจากช่องด้านบน';
      stEl.className = 'ck-status-note';
    }
  });

  containerEl.querySelector('#ckBtnSaveJson').addEventListener('click', function(){
    const payload = opts.getPayload();
    const cleanProj = String((payload.meta && payload.meta.proj) || opts.itemName || opts.toolId || 'project')
      .replace(/[\\/:*?"<>|\s]+/g, '_').slice(0, 40);
    const fn = [opts.toolId || 'calc', cleanProj, new Date().toISOString().slice(0, 10)].filter(Boolean).join('_') + '.calc.json';
    downloadJsonFile(fn, {
      app: 'phonekomkrit-civil-calc',
      tool: opts.toolId,
      exportedAt: new Date().toISOString(),
      state: payload.state,
      meta: payload.meta
    });
    stEl.textContent = '✓ ดาวน์โหลดไฟล์ ' + fn + ' เรียบร้อยแล้ว';
    stEl.className = 'ck-status-note ok';
  });

  const fileIn = containerEl.querySelector('#ckFileJsonIn');
  containerEl.querySelector('#ckBtnLoadJson').addEventListener('click', function(){
    fileIn.value = '';
    fileIn.click();
  });
  fileIn.addEventListener('change', function(){
    const f = fileIn.files && fileIn.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = function(){
      try {
        const obj = JSON.parse(String(reader.result || '{}'));
        if (!obj || typeof obj !== 'object' || !obj.state){
          stEl.textContent = 'ไฟล์ JSON ไม่ใช่รูปแบบข้อมูลของรายการคำนวณนี้';
          stEl.className = 'ck-status-note err';
          return;
        }
        if (obj.tool && opts.toolId && obj.tool !== opts.toolId){
          stEl.textContent = 'ไฟล์นี้เป็นของหมวด "' + obj.tool + '" ไม่ตรงกับหมวดปัจจุบัน ("' + opts.toolId + '")';
          stEl.className = 'ck-status-note err';
          return;
        }
        opts.applyPayload({ state: obj.state, meta: obj.meta || {} });
        stEl.textContent = '✓ โหลดข้อมูลจากไฟล์ ' + f.name + ' สำเร็จ';
        stEl.className = 'ck-status-note ok';
      } catch (e){
        stEl.textContent = 'อ่านไฟล์ไม่สำเร็จ กรุณาเลือกไฟล์ .json ที่บันทึกจากระบบ';
        stEl.className = 'ck-status-note err';
      }
    };
    reader.readAsText(f);
  });
}

/* ============================================================================
   8. High-Level Tool Shell Controller (initTool) for Standard Calculator Pages
   ============================================================================ */
function initTool(opts){
  const toolId = opts.toolId;
  const toolTitle = opts.toolTitle || document.title;
  const itemLabel = opts.itemLabel || 'ชิ้นงาน';
  const qrSrc = opts.qrSrc || CFG.qrRelPath || '../shared/qr.jpg';

  const urlParams = new URLSearchParams(location.search);
  const rawItem = (urlParams.get('item') || '').trim();
  const ITEM_NAME = rawItem.replace(/[^a-zA-Z0-9ก-๙_\-./]/g, '').slice(0, 30);

  const STATE_PREFIX = 'calc_' + toolId + '_state_v1';
  const META_PREFIX  = 'calc_' + toolId + '_meta_v1';
  const STATE_KEY = ITEM_NAME ? (STATE_PREFIX + '__' + ITEM_NAME) : STATE_PREFIX;
  const META_KEY  = ITEM_NAME ? (META_PREFIX + '__' + ITEM_NAME) : META_PREFIX;

  const todayIso = (function(){
    const d = new Date();
    return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
  })();

  function defaultMeta(){
    return { proj: '', by: '', lic: '', date: todayIso, rid: '' };
  }

  let state = opts.defaults();
  let meta  = defaultMeta();

  // Load saved state/meta from localStorage
  try {
    const rs = localStorage.getItem(STATE_KEY);
    if (rs) state = Object.assign(opts.defaults(), JSON.parse(rs));
  } catch (e){}
  try {
    let rm = localStorage.getItem(META_KEY);
    if (!rm && ITEM_NAME) rm = localStorage.getItem(META_PREFIX);
    if (rm) meta = Object.assign(defaultMeta(), JSON.parse(rm));
  } catch (e){}

  // Override with ?s= shared payload if present in URL (without overwriting saved storage until edited)
  const sharedParam = urlParams.get('s');
  if (sharedParam){
    const decoded = decodeSharePayload(sharedParam);
    if (decoded && decoded.state){
      state = Object.assign(opts.defaults(), decoded.state);
      if (decoded.meta) meta = Object.assign(defaultMeta(), decoded.meta);
    }
  }

  const ref4 = getOrCreateReportRef(STATE_KEY, meta);
  syncDocumentUnlockClass(ref4);

  function saveState(){
    try { localStorage.setItem(STATE_KEY, JSON.stringify(state)); } catch (e){}
  }
  function saveMeta(){
    try { localStorage.setItem(META_KEY, JSON.stringify(meta)); } catch (e){}
  }

  // Inject info icons
  document.querySelectorAll('button.info-btn[data-help]').forEach(function(btn){
    if (!btn.innerHTML.trim()) btn.innerHTML = INFO_ICON_SVG;
  });

  // Sheet & Report Overlay references
  const sheetBackdrop = document.getElementById('sheetBackdrop');
  const sheetPanel    = document.getElementById('sheetPanel');
  const sheetTitle    = document.getElementById('sheetTitle');
  const sheetBody     = document.getElementById('sheetBody');
  const sheetCloseBtn = document.getElementById('sheetCloseBtn');

  const reportOverlay  = document.getElementById('reportOverlay');
  const reportViewport = document.getElementById('reportViewport');
  const a4ScaleOuter   = document.getElementById('a4ScaleOuter');
  const a4Sheet        = document.getElementById('a4Sheet');
  const btnReportPrint = document.getElementById('btnReportPrint');
  const btnReportClose = document.getElementById('btnReportClose');

  let sheetIsOpen = false;
  let reportIsOpen = false;
  let lastTriggerEl = null;
  let lastReportTriggerEl = null;

  function openSheet(titleTxt, bodyHtml, triggerEl, isWide){
    if (!sheetBackdrop) return;
    lastTriggerEl = triggerEl || document.activeElement;
    sheetTitle.textContent = titleTxt;
    sheetBody.innerHTML = bodyHtml;
    sheetPanel.classList.toggle('wide', !!isWide);
    sheetBody.scrollTop = 0;
    sheetIsOpen = true;
    sheetBackdrop.classList.add('open');
    sheetBackdrop.setAttribute('aria-hidden', 'false');
    document.body.style.overflow = 'hidden';
  }

  function closeSheet(){
    if (!sheetIsOpen || !sheetBackdrop) return;
    sheetIsOpen = false;
    sheetBackdrop.classList.remove('open');
    sheetBackdrop.setAttribute('aria-hidden', 'true');
    if (!reportIsOpen) document.body.style.overflow = '';
    if (lastTriggerEl && typeof lastTriggerEl.focus === 'function' && document.contains(lastTriggerEl)){
      lastTriggerEl.focus();
    }
  }

  if (sheetCloseBtn) sheetCloseBtn.addEventListener('click', closeSheet);
  if (sheetBackdrop) sheetBackdrop.addEventListener('click', function(e){
    if (e.target === sheetBackdrop) closeSheet();
  });

  // Inject LINE In-App Browser warning & Unlock button into Report Overlay Topbar
  let btnReportUnlock = document.getElementById('btnReportUnlock');
  if (reportOverlay && !btnReportUnlock){
    const actWrap = reportOverlay.querySelector('.report-actions');
    if (actWrap){
      btnReportUnlock = document.createElement('button');
      btnReportUnlock.type = 'button';
      btnReportUnlock.id = 'btnReportUnlock';
      btnReportUnlock.className = 'report-unlock-btn is-locked';
      actWrap.insertBefore(btnReportUnlock, actWrap.firstChild);
    }
    if (isLineInAppBrowser()){
      const banner = document.createElement('div');
      banner.className = 'line-inapp-banner';
      banner.textContent = '⚠ คุณกำลังเปิดผ่านแอป LINE หากกดบันทึก PDF ไม่ได้ กรุณากดเมนูมุมขวาบนเพื่อ "เปิดใน Safari หรือ Chrome"';
      reportOverlay.insertBefore(banner, reportViewport);
    }
  }

  function refreshUnlockButtons(){
    const st = syncDocumentUnlockClass(ref4);
    if (btnReportUnlock){
      if (st.unlocked){
        btnReportUnlock.className = 'report-unlock-btn';
        btnReportUnlock.innerHTML = '✓ ไร้ลายน้ำแล้ว';
      } else {
        btnReportUnlock.className = 'report-unlock-btn is-locked';
        btnReportUnlock.innerHTML = '✨ ลบลายน้ำ ' + (CFG.priceSingleReport || 50) + '฿';
      }
    }
    if (btnReportPrint){
      const sp = btnReportPrint.querySelector('span');
      if (sp) sp.textContent = st.unlocked ? 'พิมพ์ / บันทึก PDF' : 'พิมพ์ PDF (ฟรี มีลายน้ำ)';
    }
  }

  function openUnlockDialog(triggerEl){
    openSheet('ปลดล็อกรายงาน PDF ไร้ลายน้ำ', buildUnlockModalHTML(ref4, toolTitle, qrSrc), triggerEl, false);
    bindUnlockModalEvents(sheetBody, ref4, toolTitle, qrSrc, function(){
      refreshUnlockButtons();
      openSheet('ปลดล็อกสำเร็จ', buildUnlockModalHTML(ref4, toolTitle, qrSrc), triggerEl, false);
    });
  }

  if (btnReportUnlock){
    btnReportUnlock.addEventListener('click', function(e){
      openUnlockDialog(e.currentTarget);
    });
  }

  function fitA4Sheet(){
    if (!reportIsOpen || !reportViewport || !a4ScaleOuter || !a4Sheet) return;
    const cs = window.getComputedStyle(reportViewport);
    const padX = (parseFloat(cs.paddingLeft) || 0) + (parseFloat(cs.paddingRight) || 0);
    const availW = Math.max(220, reportViewport.clientWidth - padX);
    const sheetW = 794;
    const scale = Math.min(1, availW / sheetW);
    a4Sheet.style.transform = 'scale(' + scale.toFixed(4) + ')';
    a4ScaleOuter.style.width = Math.round(sheetW * scale) + 'px';
    const natH = a4Sheet.offsetHeight || a4Sheet.scrollHeight || 1123;
    a4ScaleOuter.style.height = Math.ceil(natH * scale) + 'px';
  }

  let autoPrintRoot = document.getElementById('ckAutoPrintRoot');
  if (!autoPrintRoot && typeof opts.buildReportHTML === 'function'){
    autoPrintRoot = document.createElement('div');
    autoPrintRoot.id = 'ckAutoPrintRoot';
    autoPrintRoot.className = 'ck-auto-print-root';
    document.body.appendChild(autoPrintRoot);
    document.body.classList.add('has-ck-print-root');
  }

  function syncPrintRootHTML(){
    if (typeof opts.buildReportHTML !== 'function') return '';
    const html = opts.buildReportHTML(state, meta, ITEM_NAME);
    if (autoPrintRoot) autoPrintRoot.innerHTML = html;
    return html;
  }

  function openReportOverlay(triggerEl){
    if (!reportOverlay || !a4Sheet) return;
    if (sheetIsOpen) closeSheet();
    lastReportTriggerEl = triggerEl || document.activeElement;
    refreshUnlockButtons();
    const innerHtml = syncPrintRootHTML();
    a4Sheet.innerHTML = buildWatermarkHTML('preview') + innerHtml;
    a4Sheet.classList.toggle('unlocked', getUnlockStatus(ref4).unlocked);
    reportViewport.scrollTop = 0;

    reportIsOpen = true;
    reportOverlay.classList.add('open');
    reportOverlay.setAttribute('aria-hidden', 'false');
    document.body.style.overflow = 'hidden';

    requestAnimationFrame(function(){
      fitA4Sheet();
      setTimeout(fitA4Sheet, 80);
      if (btnReportClose) btnReportClose.focus();
    });
  }

  function closeReportOverlay(){
    if (!reportIsOpen || !reportOverlay) return;
    reportIsOpen = false;
    reportOverlay.classList.remove('open');
    reportOverlay.setAttribute('aria-hidden', 'true');
    if (!sheetIsOpen) document.body.style.overflow = '';
    if (lastReportTriggerEl && typeof lastReportTriggerEl.focus === 'function' && document.contains(lastReportTriggerEl)){
      lastReportTriggerEl.focus();
    }
  }

  function printReport(){
    refreshUnlockButtons();
    syncPrintRootHTML();
    const restore = function(){
      if (reportIsOpen || sheetIsOpen) document.body.style.overflow = 'hidden';
    };
    document.body.style.overflow = '';
    window.addEventListener('afterprint', restore, { once: true });
    window.print();
    setTimeout(restore, 350);
  }

  window.addEventListener('beforeprint', function(){
    refreshUnlockButtons();
    syncPrintRootHTML();
  });
  if (btnReportClose) btnReportClose.addEventListener('click', closeReportOverlay);
  if (btnReportPrint) btnReportPrint.addEventListener('click', printReport);
  window.addEventListener('resize', function(){ if (reportIsOpen) fitA4Sheet(); }, { passive: true });
  document.addEventListener('keydown', function(e){
    if (e.key === 'Escape'){
      if (sheetIsOpen) closeSheet();
      else if (reportIsOpen) closeReportOverlay();
    }
  });

  // Help ⓘ button delegation
  document.addEventListener('click', function(e){
    const btn = e.target.closest('button.info-btn[data-help]');
    if (!btn) return;
    const key = btn.dataset.help;
    const hMap = opts.helpMap || {};
    const info = hMap[key] || {
      title: 'คำอธิบายข้อมูล',
      desc: 'ระบุค่าพารามิเตอร์ตามแบบก่อสร้างหรือรายการประกอบแบบ',
      rec: ''
    };
    let html = '<p class="help-desc">' + esc(info.desc) + '</p><div class="help-meta-list">';
    if (info.rec) html += '<div class="help-meta-item"><b>ค่าแนะนำ / ข้อกำหนดมาตรฐาน</b>' + esc(info.rec) + '</div>';
    if (info.std) html += '<div class="help-meta-item"><b>อ้างอิง</b>' + esc(info.std) + '</div>';
    html += '</div>';
    openSheet(info.title || key, html, btn, false);
  });

  // Multi-Item Switcher (?item=...)
  const btnItem = document.getElementById('btnItem');
  const itemChipTxt = document.getElementById('itemChipTxt');
  if (btnItem && itemChipTxt){
    if (ITEM_NAME){
      itemChipTxt.textContent = itemLabel + ' ' + ITEM_NAME;
      btnItem.classList.add('has-name');
      document.title = '[' + ITEM_NAME + '] ' + document.title;
    }
    btnItem.addEventListener('click', function(){
      const savedList = [];
      try {
        const pfx = STATE_PREFIX + '__';
        for (let i = 0; i < localStorage.length; i++){
          const k = localStorage.key(i);
          if (k && k.indexOf(pfx) === 0) savedList.push(k.slice(pfx.length));
        }
      } catch (e){}
      savedList.sort(function(a, b){ return a.localeCompare(b, 'th', { numeric: true }); });

      const makeUrl = function(nm){
        const u = new URL(location.href);
        u.searchParams.delete('s');
        if (nm) u.searchParams.set('item', nm);
        else u.searchParams.delete('item');
        u.hash = '';
        return u.toString();
      };

      let listHtml = '<a href="' + esc(makeUrl('')) + '"' + (ITEM_NAME ? '' : ' class="cur"') + '><span>หน้าหลัก (ไม่ระบุชื่อ' + esc(itemLabel) + ')</span><span>' + (ITEM_NAME ? 'เปิด' : 'อยู่ที่นี่') + '</span></a>';
      savedList.forEach(function(nm){
        listHtml += '<a href="' + esc(makeUrl(nm)) + '"' + (nm === ITEM_NAME ? ' class="cur"' : '') + '><span>' + esc(itemLabel + ' ' + nm) + '</span><span>' + (nm === ITEM_NAME ? 'อยู่ที่นี่' : 'เปิด') + '</span></a>';
      });

      const bodyHtml = '<p class="sec-sub">แยกบันทึกหลาย' + esc(itemLabel) + 'ในโครงการเดียวกันได้ (เช่น B1, B2, F1) ข้อมูลไม่ทับกัน</p>' +
        '<div class="col-form">' +
          '<label for="ckItemNewName"><b>ชื่อ' + esc(itemLabel) + 'ใหม่</b></label>' +
          '<input id="ckItemNewName" type="text" autocomplete="off" maxlength="30" placeholder="เช่น B1, F2, P-01">' +
          '<div class="col-msg" id="ckItemMsg"></div>' +
          '<button type="button" class="btn-ios primary" id="ckItemCopyBtn">คัดลอกค่าปัจจุบันไปเปิดเป็น' + esc(itemLabel) + 'ใหม่</button>' +
        '</div>' +
        '<h4 style="margin:16px 0 6px">' + esc(itemLabel) + 'ที่บันทึกไว้ในเครื่องนี้</h4>' +
        '<div class="col-list">' + listHtml + '</div>';

      openSheet('จัดการชื่อ' + itemLabel, bodyHtml, btnItem, false);
      const inp = document.getElementById('ckItemNewName');
      const msg = document.getElementById('ckItemMsg');
      document.getElementById('ckItemCopyBtn').addEventListener('click', function(){
        const nm = inp.value.trim().replace(/[^a-zA-Z0-9ก-๙_\-./]/g, '').slice(0, 30);
        if (!nm){
          msg.textContent = 'กรุณาตั้งชื่อ' + itemLabel;
          msg.className = 'col-msg err';
          inp.focus();
          return;
        }
        try {
          localStorage.setItem(STATE_PREFIX + '__' + nm, JSON.stringify(state));
          const copyMeta = Object.assign({}, meta, { rid: '' });
          localStorage.setItem(META_PREFIX + '__' + nm, JSON.stringify(copyMeta));
        } catch (e){}
        location.href = makeUrl(nm);
      });
    });
  }

  // Header buttons
  const btnReport = document.getElementById('btnReport');
  if (btnReport) btnReport.addEventListener('click', function(e){ openReportOverlay(e.currentTarget); });

  const btnDraw = document.getElementById('btnDraw');
  if (btnDraw && typeof opts.openDrawingSheet === 'function'){
    btnDraw.addEventListener('click', function(e){ opts.openDrawingSheet(state, openSheet, e.currentTarget); });
  }

  const btnSummary = document.getElementById('btnSummary');
  if (btnSummary && typeof opts.openSummarySheet === 'function'){
    btnSummary.addEventListener('click', function(e){ opts.openSummarySheet(state, openSheet, e.currentTarget); });
  }

  // Meta Report inputs (pj_proj, pj_by, pj_lic, pj_date)
  ['proj','by','lic','date'].forEach(function(k){
    const el = document.getElementById('pj_' + k);
    if (!el) return;
    el.value = meta[k] || '';
    const onChg = function(){
      meta[k] = el.value;
      saveMeta();
      if (typeof opts.onMetaChange === 'function') opts.onMetaChange(state, meta, ITEM_NAME);
    };
    el.addEventListener('input', onChg);
    el.addEventListener('change', onChg);
  });

  // Scroll Spy & Sticky Header height
  const hdr = document.getElementById('appHeader');
  const navRail = document.getElementById('navRail');
  const navChips = Array.prototype.slice.call(document.querySelectorAll('.nav-chip'));
  function updateHdrH(){
    if (!hdr) return;
    const h = Math.ceil(hdr.getBoundingClientRect().height);
    if (h > 0) document.documentElement.style.setProperty('--header-h', h + 'px');
  }
  updateHdrH();
  window.addEventListener('resize', updateHdrH, { passive: true });
  navChips.forEach(function(chip){
    chip.addEventListener('click', function(e){
      const secId = chip.dataset.sec;
      const el = secId ? document.getElementById(secId) : null;
      if (!el) return;
      e.preventDefault();
      navChips.forEach(function(c){ c.classList.toggle('active', c === chip); });
      const hdrH = hdr ? hdr.getBoundingClientRect().height : 100;
      const y = el.getBoundingClientRect().top + window.scrollY - hdrH - 10;
      window.scrollTo({ top: Math.max(0, y), behavior: 'smooth' });
    });
  });

  // Prevent accidental wheel change on focused number inputs
  document.addEventListener('wheel', function(e){
    const t = e.target;
    if (t && t.tagName === 'INPUT' && t.type === 'number' && document.activeElement === t){
      t.blur();
    }
  }, { passive: true });

  // Footer Share / JSON / Support cards
  const footerContainer = document.getElementById('ckFooterContainer');
  if (footerContainer){
    renderFooterCards(footerContainer, {
      toolId: toolId,
      itemName: ITEM_NAME,
      qrSrc: qrSrc,
      getPayload: function(){ return { state: state, meta: meta }; },
      applyPayload: function(p){
        state = Object.assign(opts.defaults(), p.state || {});
        if (p.meta) meta = Object.assign(defaultMeta(), p.meta, { rid: ref4 });
        saveState();
        saveMeta();
        ['proj','by','lic','date'].forEach(function(k){
          const el = document.getElementById('pj_' + k);
          if (el) el.value = meta[k] || '';
        });
        if (typeof opts.onResetOrImport === 'function') opts.onResetOrImport(state, meta);
      }
    });
  }

  refreshUnlockButtons();

  return {
    getState: function(){ return state; },
    setState: function(next){ state = next; saveState(); },
    saveState: saveState,
    getMeta: function(){ return meta; },
    resetAll: function(){
      state = opts.defaults();
      meta = Object.assign(defaultMeta(), { rid: ref4 });
      saveState();
      saveMeta();
      ['proj','by','lic','date'].forEach(function(k){
        const el = document.getElementById('pj_' + k);
        if (el) el.value = meta[k] || '';
      });
      if (typeof opts.onResetOrImport === 'function') opts.onResetOrImport(state, meta);
    },
    itemName: ITEM_NAME,
    ref4: ref4,
    openSheet: openSheet,
    closeSheet: closeSheet,
    openReportOverlay: openReportOverlay,
    openUnlockDialog: openUnlockDialog,
    updateHeaderStatus: function(cls, labelText){
      if (!btnSummary) return;
      btnSummary.classList.remove('ok', 'bad', 'warn');
      btnSummary.classList.add(cls === 'bad' || cls === 'fail' ? 'bad' : (cls === 'warn' ? 'warn' : 'ok'));
      if (labelText) btnSummary.setAttribute('aria-label', labelText);
    }
  };
}

/* ============================================================================
   9. Drop-in Enhancer for Existing Tools (column/ & scaffold/)
   ============================================================================ */
function attachExistingReportUnlock(opts){
  const toolId = opts.toolId;
  const toolTitle = opts.toolTitle || document.title;
  const storageKey = opts.storageKey || toolId;
  const qrSrc = opts.qrSrc || CFG.qrRelPath || '../shared/qr.jpg';
  const ref4 = getOrCreateReportRef(storageKey, null);
  syncDocumentUnlockClass(ref4);

  function showStandaloneUnlockModal(){
    let bd = document.getElementById('ckStandaloneModal');
    if (!bd){
      bd = document.createElement('div');
      bd.id = 'ckStandaloneModal';
      bd.className = 'noprint';
      bd.style.cssText = 'position:fixed;inset:0;z-index:2500;background:rgba(0,0,0,.52);display:flex;align-items:center;justify-content:center;padding:14px';
      document.body.appendChild(bd);
    }
    const renderInner = function(){
      bd.innerHTML =
        '<div style="background:var(--card,#fff);color:var(--ink,#111827);border-radius:16px;max-width:480px;width:100%;max-height:90vh;overflow:auto;padding:16px 18px;box-shadow:0 12px 36px rgba(0,0,0,.3)">' +
          '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;border-bottom:1px solid var(--line,#e5e7eb);padding-bottom:10px;margin-bottom:12px">' +
            '<h3 style="margin:0;font-size:1.08rem">ปลดล็อกรายงาน PDF ไร้ลายน้ำ</h3>' +
            '<button type="button" id="ckStdClose" style="min-height:38px;padding:0 12px;border:none;border-radius:8px;background:transparent;color:var(--accent,#005ecb);font-weight:700;cursor:pointer">ปิด</button>' +
          '</div>' +
          buildUnlockModalHTML(ref4, toolTitle, qrSrc) +
        '</div>';
      bd.querySelector('#ckStdClose').onclick = function(){ bd.remove(); };
      bd.onclick = function(e){ if (e.target === bd) bd.remove(); };
      bindUnlockModalEvents(bd, ref4, toolTitle, qrSrc, function(){
        if (typeof opts.onUnlockChange === 'function') opts.onUnlockChange(getUnlockStatus(ref4));
        renderInner();
      });
    };
    renderInner();
  }

  return {
    ref4: ref4,
    getStatus: function(){ return syncDocumentUnlockClass(ref4); },
    openUnlockModal: showStandaloneUnlockModal,
    buildWatermarkHTML: buildWatermarkHTML,
    openQrZoom: openQrZoom,
    isLineInAppBrowser: isLineInAppBrowser
  };
}

window.CalcKit = {
  INFO_ICON_SVG: INFO_ICON_SVG,
  esc: esc,
  isNum: isNum,
  fmt: fmt,
  fmtInt: fmtInt,
  fmtClean: fmtClean,
  formatReportDate: formatReportDate,
  badgeHTML: badgeHTML,
  makeCheckItem: makeCheckItem,
  summarizeCheckItems: summarizeCheckItems,
  buildCheckListHTML: buildCheckListHTML,
  buildPrintSingleTableHTML: buildPrintSingleTableHTML,
  renderCheckList: renderCheckList,
  buildVerdictHTML: buildVerdictHTML,
  buildPrintDocHeaderHTML: buildPrintDocHeaderHTML,
  buildPrintSignHTML: buildPrintSignHTML,
  buildWatermarkHTML: buildWatermarkHTML,
  getUnlockStatus: getUnlockStatus,
  verifyAndSaveUnlockToken: verifyAndSaveUnlockToken,
  encodeSharePayload: encodeSharePayload,
  decodeSharePayload: decodeSharePayload,
  renderFooterCards: renderFooterCards,
  openQrZoom: openQrZoom,
  initTool: initTool,
  attachExistingReportUnlock: attachExistingReportUnlock
};

})();
