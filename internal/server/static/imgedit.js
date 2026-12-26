// pbin in-browser image annotator.
//
// Non-destructive while editing: the base image stays untouched, annotations
// live in a small object list (image-pixel coordinates) and crop is just a
// viewport. Only on save is everything flattened into a fresh bitmap via
// canvas and uploaded as a new revision (PUT /api/paste/{id}/image). Because
// the output is re-rendered pixels, redactions are real (no hidden layers, and
// EXIF/metadata from the original is dropped).
(function () {
  'use strict';

  const TOOLS = [
    ['select', 'select / move (V)', 'v'],
    ['crop', 'crop (C)', 'c'],
    ['rect', 'rectangle (R)', 'r'],
    ['ellipse', 'circle / ellipse (O)', 'o'],
    ['arrow', 'arrow (A)', 'a'],
    ['text', 'text (T)', 't'],
    ['redact', 'redact (X)', 'x'],
  ];
  const ICONS = {
    select: '<path d="M4 3l7 17 2.5-7.5L21 10z"/>',
    crop: '<path d="M6 2v14a2 2 0 002 2h14"/><path d="M18 22V8a2 2 0 00-2-2H2"/>',
    rect: '<rect x="3" y="5" width="18" height="14" rx="1"/>',
    ellipse: '<ellipse cx="12" cy="12" rx="9" ry="7"/>',
    arrow: '<line x1="5" y1="19" x2="19" y2="5"/><polyline points="9 5 19 5 19 15"/>',
    text: '<polyline points="4 7 4 4 20 4 20 7"/><line x1="12" y1="4" x2="12" y2="20"/><line x1="8" y1="20" x2="16" y2="20"/>',
    redact: '<rect x="3" y="8" width="18" height="8" fill="currentColor"/>',
  };
  const svg = (inner) => '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + inner + '</svg>';

  let panel, stage, canvas, ctx, statusEl, warnEl, saveBtn, textInput = null;
  let img = null, W = 0, H = 0, pasteId = '', srcCT = '';
  let st = { objs: [], crop: null };       // editable document state
  let hist = [], hIdx = -1;                // undo stack of JSON snapshots
  let tool = 'rect', sel = -1, drag = null;
  let color = '#ff2d55', redactColor = '#000000', sizeMul = 1;
  let baseLW = 3;

  // ---- setup ---------------------------------------------------------------

  function build() {
    panel = document.getElementById('ie-panel');
    pasteId = panel.dataset.id;
    srcCT = (panel.dataset.ct || '').split(';')[0].trim().toLowerCase();

    const bar = document.createElement('div');
    bar.className = 'ie-toolbar';
    const tg = group(bar);
    TOOLS.forEach(([id, title]) => {
      const b = btn(tg, svg(ICONS[id]), title, () => setTool(id));
      b.dataset.tool = id;
    });

    const og = group(bar);
    const col = document.createElement('input');
    col.type = 'color'; col.value = color; col.title = 'annotation colour';
    col.oninput = () => { color = col.value; if (sel >= 0 && st.objs[sel].t !== 'redact') { st.objs[sel].c = color; commit(); } };
    og.appendChild(col);
    const size = document.createElement('select');
    size.title = 'stroke / text size';
    [['0.5', 'thin'], ['1', 'medium'], ['2', 'thick'], ['3', 'huge']].forEach(([v, l]) => size.add(new Option(l, v, v === '1', v === '1')));
    size.onchange = () => { sizeMul = parseFloat(size.value); };
    og.appendChild(size);
    const rc = document.createElement('select');
    rc.title = 'redaction fill';
    rc.add(new Option('redact: black', '#000000', true, true));
    rc.add(new Option('redact: grey', '#808080'));
    rc.add(new Option('redact: white', '#ffffff'));
    rc.onchange = () => { redactColor = rc.value; if (sel >= 0 && st.objs[sel].t === 'redact') { st.objs[sel].c = redactColor; commit(); } };
    og.appendChild(rc);

    const eg = group(bar);
    btn(eg, 'undo', 'undo (Ctrl+Z)', undo);
    btn(eg, 'redo', 'redo (Ctrl+Shift+Z)', redo);
    btn(eg, 'delete', 'delete selected (Del)', delSel);
    btn(eg, 'reset crop', 'remove crop', () => { st.crop = null; commit(); });

    const sg = group(bar);
    sg.classList.add('ie-right');
    statusEl = document.createElement('span');
    statusEl.className = 'edit-status';
    sg.appendChild(statusEl);
    saveBtn = btn(sg, 'save as new version', 'save (Ctrl+S)', save);
    saveBtn.className = 'edit-save-btn';
    const cb = btn(sg, 'cancel', 'discard changes', close);
    cb.className = 'edit-cancel-btn';

    warnEl = document.createElement('div');
    warnEl.className = 'edit-status';
    warnEl.style.display = 'none';
    warnEl.style.color = '#f5a623';
    warnEl.textContent = 'Note: the unredacted original remains in owner/admin revision history — use "purge history" after saving (or delete and re-upload) to remove it permanently.';

    stage = document.createElement('div');
    stage.className = 'ie-stage';
    canvas = document.createElement('canvas');
    stage.appendChild(canvas);
    panel.appendChild(bar);
    panel.appendChild(warnEl);
    panel.appendChild(stage);
    ctx = canvas.getContext('2d');

    canvas.addEventListener('pointerdown', onDown);
    canvas.addEventListener('pointermove', onMove);
    canvas.addEventListener('pointerup', onUp);
    canvas.addEventListener('pointercancel', onUp);
    canvas.addEventListener('dblclick', onDbl);
    document.addEventListener('keydown', onKey, true);
    window.addEventListener('resize', () => isOpen() && render());
  }

  function updateRedactWarning() {
    if (!warnEl) return;
    const show = tool === 'redact' || st.objs.some((o) => o.t === 'redact');
    warnEl.style.display = show ? 'block' : 'none';
  }

  function group(parent) { const g = document.createElement('div'); g.className = 'ie-group'; parent.appendChild(g); return g; }
  function btn(parent, html, title, fn) {
    const b = document.createElement('button');
    b.type = 'button'; b.className = 'ie-btn'; b.innerHTML = html; b.title = title; b.onclick = fn;
    parent.appendChild(b); return b;
  }
  function isOpen() { return panel && panel.classList.contains('open'); }
  function status(msg, err) { statusEl.textContent = msg || ''; statusEl.className = 'edit-status' + (err ? ' err' : ''); }

  function open() {
    if (!panel) build();
    panel.classList.add('open');
    const content = document.getElementById('paste-content');
    if (content) content.style.display = 'none';
    const tb = document.getElementById('annotate-toggle-btn');
    if (tb) tb.classList.add('active');
    status('loading…');
    img = new Image();
    img.onload = () => {
      W = img.naturalWidth; H = img.naturalHeight;
      baseLW = Math.max(2, Math.round(Math.max(W, H) / 250));
      st = { objs: [], crop: null }; hist = []; hIdx = -1; sel = -1;
      commit(true);
      setTool('rect');
      status(W + '×' + H);
    };
    img.onerror = () => status('cannot load image', true);
    img.src = panel.dataset.src;
  }

  function close() {
    if (hIdx > 0 && !confirm('Discard image edits?')) return;
    closeText(false);
    panel.classList.remove('open');
    const content = document.getElementById('paste-content');
    if (content) content.style.display = '';
    const tb = document.getElementById('annotate-toggle-btn');
    if (tb) tb.classList.remove('active');
  }

  function setTool(t) {
    closeText(true);
    tool = t;
    if (t !== 'select') sel = -1;
    panel.querySelectorAll('[data-tool]').forEach((b) => b.classList.toggle('active', b.dataset.tool === t));
    canvas.style.cursor = t === 'select' ? 'default' : t === 'text' ? 'text' : 'crosshair';
    updateRedactWarning();
    render();
  }

  // ---- history -------------------------------------------------------------

  function commit(initial) {
    hist = hist.slice(0, hIdx + 1);
    hist.push(JSON.stringify(st));
    hIdx = hist.length - 1;
    if (!initial) changes();
    updateRedactWarning();
    render();
  }
  function changes() { status(hIdx ? hIdx + ' change' + (hIdx === 1 ? '' : 's') : 'no changes'); }
  function undo() { closeText(false); if (hIdx > 0) { hIdx--; st = JSON.parse(hist[hIdx]); sel = -1; changes(); updateRedactWarning(); render(); } }
  function redo() { closeText(false); if (hIdx < hist.length - 1) { hIdx++; st = JSON.parse(hist[hIdx]); sel = -1; changes(); updateRedactWarning(); render(); } }
  function delSel() { if (sel >= 0) { st.objs.splice(sel, 1); sel = -1; commit(); } }

  // ---- geometry ------------------------------------------------------------

  // Region of the image currently displayed (crop tool shows everything).
  function view() {
    if (tool === 'crop' || !st.crop) return { x: 0, y: 0, w: W, h: H };
    return st.crop;
  }
  function toImg(e) {
    const r = canvas.getBoundingClientRect(), v = view();
    return {
      x: v.x + (e.clientX - r.left) * v.w / r.width,
      y: v.y + (e.clientY - r.top) * v.h / r.height,
    };
  }
  function screenScale() { return canvas.getBoundingClientRect().width / view().w || 1; }
  function norm(o) {
    if (o.w < 0) { o.x += o.w; o.w = -o.w; }
    if (o.h < 0) { o.y += o.h; o.h = -o.h; }
    return o;
  }
  function clampRect(r) {
    const x1 = Math.max(0, Math.min(W, Math.round(r.x))), y1 = Math.max(0, Math.min(H, Math.round(r.y)));
    const x2 = Math.max(0, Math.min(W, Math.round(r.x + r.w))), y2 = Math.max(0, Math.min(H, Math.round(r.y + r.h)));
    return { x: x1, y: y1, w: x2 - x1, h: y2 - y1 };
  }
  function textBox(o) {
    ctx.save();
    ctx.font = fontFor(o.fs);
    const lines = o.s.split('\n');
    const w = Math.max(...lines.map((l) => ctx.measureText(l).width));
    ctx.restore();
    return { x: o.x, y: o.y, w: w, h: lines.length * o.fs * 1.2 };
  }
  function bbox(o) {
    if (o.t === 'arrow') return norm({ x: o.x1, y: o.y1, w: o.x2 - o.x1, h: o.y2 - o.y1 });
    if (o.t === 'text') return textBox(o);
    return norm({ x: o.x, y: o.y, w: o.w, h: o.h });
  }
  function distSeg(p, a, b) {
    const dx = b.x - a.x, dy = b.y - a.y, l2 = dx * dx + dy * dy;
    let t = l2 ? ((p.x - a.x) * dx + (p.y - a.y) * dy) / l2 : 0;
    t = Math.max(0, Math.min(1, t));
    return Math.hypot(p.x - (a.x + t * dx), p.y - (a.y + t * dy));
  }
  function hit(p) {
    const tol = 6 / screenScale();
    for (let i = st.objs.length - 1; i >= 0; i--) {
      const o = st.objs[i];
      if (o.t === 'arrow') {
        if (distSeg(p, { x: o.x1, y: o.y1 }, { x: o.x2, y: o.y2 }) <= tol + o.lw) return i;
        continue;
      }
      const b = bbox(o);
      if (p.x >= b.x - tol && p.x <= b.x + b.w + tol && p.y >= b.y - tol && p.y <= b.y + b.h + tol) return i;
    }
    return -1;
  }
  function fontFor(fs) { return '600 ' + fs + 'px system-ui, -apple-system, "Segoe UI", Roboto, sans-serif'; }

  // ---- rendering -----------------------------------------------------------

  function drawObj(c, o) {
    c.save();
    c.lineJoin = 'round'; c.lineCap = 'round';
    switch (o.t) {
      case 'redact':
        // Fully opaque fill: the pixels underneath are gone after flattening.
        c.globalAlpha = 1;
        c.fillStyle = o.c;
        c.fillRect(o.x, o.y, o.w, o.h);
        break;
      case 'rect':
        c.strokeStyle = o.c; c.lineWidth = o.lw;
        c.strokeRect(o.x, o.y, o.w, o.h);
        break;
      case 'ellipse':
        c.strokeStyle = o.c; c.lineWidth = o.lw;
        c.beginPath();
        c.ellipse(o.x + o.w / 2, o.y + o.h / 2, Math.abs(o.w / 2), Math.abs(o.h / 2), 0, 0, Math.PI * 2);
        c.stroke();
        break;
      case 'arrow': {
        const ang = Math.atan2(o.y2 - o.y1, o.x2 - o.x1);
        const head = Math.max(10, o.lw * 4.5);
        const len = Math.hypot(o.x2 - o.x1, o.y2 - o.y1);
        const back = Math.min(head * 0.8, len);
        c.strokeStyle = o.c; c.fillStyle = o.c; c.lineWidth = o.lw;
        c.beginPath();
        c.moveTo(o.x1, o.y1);
        c.lineTo(o.x2 - back * Math.cos(ang), o.y2 - back * Math.sin(ang));
        c.stroke();
        c.beginPath();
        c.moveTo(o.x2, o.y2);
        c.lineTo(o.x2 - head * Math.cos(ang - 0.45), o.y2 - head * Math.sin(ang - 0.45));
        c.lineTo(o.x2 - head * Math.cos(ang + 0.45), o.y2 - head * Math.sin(ang + 0.45));
        c.closePath();
        c.fill();
        break;
      }
      case 'text': {
        c.font = fontFor(o.fs);
        c.textBaseline = 'top';
        // Contrasting halo keeps text legible on any background.
        const halo = luminance(o.c) > 0.5 ? '#000' : '#fff';
        c.lineWidth = Math.max(2, o.fs / 7);
        c.strokeStyle = halo;
        o.s.split('\n').forEach((line, i) => {
          const y = o.y + i * o.fs * 1.2;
          c.strokeText(line, o.x, y);
          c.fillStyle = o.c;
          c.fillText(line, o.x, y);
        });
        break;
      }
    }
    c.restore();
  }
  function luminance(hex) {
    const n = parseInt(hex.slice(1), 16);
    return (0.299 * (n >> 16 & 255) + 0.587 * (n >> 8 & 255) + 0.114 * (n & 255)) / 255;
  }

  function paint(c, v) {
    c.setTransform(1, 0, 0, 1, -v.x, -v.y);
    c.drawImage(img, 0, 0);
    st.objs.forEach((o) => { if (!o.hidden) drawObj(c, o); });
  }

  function render() {
    if (!img || !W) return;
    const v = view();
    if (canvas.width !== v.w || canvas.height !== v.h) { canvas.width = v.w; canvas.height = v.h; }
    const maxW = stage.clientWidth || v.w;
    const scale = Math.min(1, maxW / v.w, (window.innerHeight * 0.8) / v.h);
    canvas.style.width = Math.max(1, Math.round(v.w * scale)) + 'px';
    canvas.style.height = Math.max(1, Math.round(v.h * scale)) + 'px';
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    paint(ctx, v);
    const px = 1 / (scale || 1);  // one screen pixel in image units
    if (sel >= 0 && st.objs[sel]) {
      const b = bbox(st.objs[sel]);
      ctx.save();
      ctx.setLineDash([5 * px, 4 * px]);
      ctx.lineWidth = px; ctx.strokeStyle = '#4a90d9';
      ctx.strokeRect(b.x - 4 * px, b.y - 4 * px, b.w + 8 * px, b.h + 8 * px);
      ctx.restore();
    }
    if (tool === 'crop') {
      const cr = (drag && drag.mode === 'crop') ? clampRect(norm({ ...drag.rect })) : st.crop;
      if (cr) {
        ctx.save();
        ctx.fillStyle = 'rgba(0,0,0,.55)';
        ctx.beginPath();
        ctx.rect(0, 0, W, H);
        ctx.rect(cr.x, cr.y, cr.w, cr.h);
        ctx.fill('evenodd');
        ctx.setLineDash([6 * px, 4 * px]);
        ctx.lineWidth = 1.5 * px; ctx.strokeStyle = '#fff';
        ctx.strokeRect(cr.x, cr.y, cr.w, cr.h);
        ctx.restore();
      }
    }
  }

  // ---- pointer interaction -------------------------------------------------

  function onDown(e) {
    if (e.button !== 0) return;
    if (textInput) { closeText(true); return; }
    const p = toImg(e);
    canvas.setPointerCapture(e.pointerId);
    const lw = baseLW * sizeMul;
    switch (tool) {
      case 'select': {
        sel = hit(p);
        if (sel >= 0) drag = { mode: 'move', start: p, orig: JSON.parse(JSON.stringify(st.objs[sel])), moved: false };
        render();
        break;
      }
      case 'crop':
        drag = { mode: 'crop', start: p, rect: { x: p.x, y: p.y, w: 0, h: 0 } };
        break;
      case 'rect': case 'ellipse':
        st.objs.push({ t: tool, x: p.x, y: p.y, w: 0, h: 0, c: color, lw: lw });
        drag = { mode: 'create', idx: st.objs.length - 1 };
        break;
      case 'redact':
        st.objs.push({ t: 'redact', x: p.x, y: p.y, w: 0, h: 0, c: redactColor });
        drag = { mode: 'create', idx: st.objs.length - 1 };
        break;
      case 'arrow':
        st.objs.push({ t: 'arrow', x1: p.x, y1: p.y, x2: p.x, y2: p.y, c: color, lw: lw });
        drag = { mode: 'create', idx: st.objs.length - 1 };
        break;
      case 'text':
        openText(p, -1);
        break;
    }
  }

  function onMove(e) {
    if (!drag) {
      if (tool === 'select') canvas.style.cursor = hit(toImg(e)) >= 0 ? 'move' : 'default';
      return;
    }
    const p = toImg(e);
    if (drag.mode === 'move') {
      const dx = p.x - drag.start.x, dy = p.y - drag.start.y, o = st.objs[sel], g = drag.orig;
      if (o.t === 'arrow') { o.x1 = g.x1 + dx; o.y1 = g.y1 + dy; o.x2 = g.x2 + dx; o.y2 = g.y2 + dy; }
      else { o.x = g.x + dx; o.y = g.y + dy; }
      drag.moved = true;
    } else if (drag.mode === 'crop') {
      drag.rect.w = p.x - drag.start.x; drag.rect.h = p.y - drag.start.y;
    } else if (drag.mode === 'create') {
      const o = st.objs[drag.idx];
      if (o.t === 'arrow') { o.x2 = p.x; o.y2 = p.y; }
      else {
        o.w = p.x - o.x; o.h = p.y - o.y;
        if (e.shiftKey && o.t !== 'redact') {   // shift: square / circle
          const m = Math.max(Math.abs(o.w), Math.abs(o.h));
          o.w = Math.sign(o.w || 1) * m; o.h = Math.sign(o.h || 1) * m;
        }
      }
    }
    render();
  }

  function onUp() {
    if (!drag) return;
    const d = drag; drag = null;
    const min = 3 / screenScale();
    if (d.mode === 'move') { if (d.moved) commit(); else render(); return; }
    if (d.mode === 'crop') {
      const r = clampRect(norm(d.rect));
      if (r.w >= min && r.h >= min) { st.crop = r; commit(); } else render();
      return;
    }
    const o = st.objs[d.idx];
    const tiny = o.t === 'arrow' ? Math.hypot(o.x2 - o.x1, o.y2 - o.y1) < min : (Math.abs(o.w) < min || Math.abs(o.h) < min);
    if (tiny) { st.objs.splice(d.idx, 1); render(); return; }
    if (o.t !== 'arrow') norm(o);
    sel = d.idx;
    commit();
  }

  function onDbl(e) {
    const i = hit(toImg(e));
    if (i >= 0 && st.objs[i].t === 'text') { sel = i; openText(null, i); }
  }

  // ---- text entry ----------------------------------------------------------

  function openText(p, idx) {
    closeText(true);
    const editing = idx >= 0 ? st.objs[idx] : null;
    const fs = editing ? editing.fs : Math.max(14, Math.round(baseLW * sizeMul * 6));
    const at = editing ? { x: editing.x, y: editing.y } : p;
    const v = view(), sc = screenScale();
    const ta = document.createElement('textarea');
    ta.className = 'ie-text';
    ta.rows = 1;
    ta.value = editing ? editing.s : '';
    ta.style.left = ((at.x - v.x) * sc + canvas.offsetLeft) + 'px';
    ta.style.top = ((at.y - v.y) * sc + canvas.offsetTop) + 'px';
    ta.style.font = fontFor(Math.max(10, fs * sc));
    ta.style.color = editing ? editing.c : color;
    ta.placeholder = 'text…';
    stage.appendChild(ta);
    textInput = { el: ta, at: at, fs: fs, idx: idx };
    if (editing) { editing.hidden = true; }
    const grow = () => { ta.style.height = 'auto'; ta.style.height = ta.scrollHeight + 'px'; ta.style.width = 'auto'; ta.style.width = Math.max(80, ta.scrollWidth + 8) + 'px'; };
    ta.addEventListener('input', grow);
    ta.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && !ev.shiftKey) { ev.preventDefault(); closeText(true); }
      else if (ev.key === 'Escape') { ev.preventDefault(); ev.stopPropagation(); closeText(false); }
    });
    ta.addEventListener('blur', () => setTimeout(() => closeText(true), 0));
    grow();
    setTimeout(() => ta.focus(), 0);
  }

  function closeText(commitIt) {
    if (!textInput) return;
    const t = textInput; textInput = null;
    const s = t.el.value.replace(/\s+$/, '');
    t.el.remove();
    if (t.idx >= 0) {
      const o = st.objs[t.idx];
      delete o.hidden;
      if (commitIt && s && s !== o.s) { o.s = s; commit(); return; }
      if (commitIt && !s) { st.objs.splice(t.idx, 1); sel = -1; commit(); return; }
      render();
      return;
    }
    if (commitIt && s) {
      st.objs.push({ t: 'text', x: t.at.x, y: t.at.y, s: s, c: color, fs: t.fs });
      sel = st.objs.length - 1;
      commit();
    }
  }

  // ---- keyboard ------------------------------------------------------------

  function onKey(e) {
    if (!isOpen()) return;
    if (textInput && e.target === textInput.el) return;
    const k = e.key.toLowerCase(), mod = e.ctrlKey || e.metaKey;
    if (mod && k === 's') { e.preventDefault(); e.stopPropagation(); save(); return; }
    if (mod && k === 'z') { e.preventDefault(); e.shiftKey ? redo() : undo(); return; }
    if (mod && k === 'y') { e.preventDefault(); redo(); return; }
    if (/^(input|select|textarea)$/i.test(e.target.tagName)) return;
    if ((k === 'delete' || k === 'backspace') && sel >= 0) { e.preventDefault(); delSel(); return; }
    if (k === 'escape') { e.stopPropagation(); if (sel >= 0) { sel = -1; render(); } else close(); return; }
    if (!mod && !e.altKey) {
      const t = TOOLS.find((x) => x[2] === k);
      if (t) { e.preventDefault(); setTool(t[0]); }
    }
  }

  // ---- save ----------------------------------------------------------------

  async function save() {
    if (saveBtn.disabled) return;
    closeText(true);
    if (hIdx <= 0) { status('nothing to save'); return; }
    const v = st.crop || { x: 0, y: 0, w: W, h: H };
    const out = document.createElement('canvas');
    out.width = v.w; out.height = v.h;
    const oc = out.getContext('2d');
    const mime = ['image/png', 'image/jpeg', 'image/webp'].includes(srcCT) ? srcCT : 'image/png';
    if (mime === 'image/jpeg') { oc.fillStyle = '#fff'; oc.fillRect(0, 0, v.w, v.h); }
    paint(oc, v);
    saveBtn.disabled = true;
    status('saving…');
    const blob = await new Promise((res) => out.toBlob(res, mime, 0.92));
    if (!blob) { status('export failed', true); saveBtn.disabled = false; return; }
    const ext = { 'image/png': '.png', 'image/jpeg': '.jpg', 'image/webp': '.webp' }[blob.type] || '.png';
    const fd = new FormData();
    fd.append('file', blob, pasteId + ext);
    try {
      const r = await fetch('/api/paste/' + pasteId + '/image', { method: 'PUT', body: fd });
      let data = {};
      try { data = await r.json(); } catch (_) {}
      if (!r.ok) throw new Error(data.error || r.status);
      hIdx = 0; // suppress discard prompt
      location.href = '/p/' + pasteId;
    } catch (err) {
      status('error: ' + err.message, true);
      saveBtn.disabled = false;
    }
  }

  window.pbinImageEditor = { open: open, close: close, toggle: () => (isOpen() ? close() : open()) };
})();
