'use strict';
// パスワード金庫（試作版 段階1）
// 暗号化・復号はすべてこの端末のブラウザ内で行い、外部へは何も送信しない。
// 設計は ../notes/セキュリティ設計.md を参照。

(() => {
  const APP_VERSION = '1.2.0'; // sw.js の VERSION と揃える
  const STORE_KEY = 'pwvault.v1';
  const KDF_ITERATIONS = 600000;     // PBKDF2-SHA256
  const AUTO_LOCK_MS = 5 * 60 * 1000; // 無操作5分でロック
  const CLIPBOARD_CLEAR_MS = 30 * 1000;
  const MIN_MASTER_LEN = 12;

  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const $ = (id) => document.getElementById(id);

  // ---- 状態（ロック中は key と data を null にする） ----
  let key = null;      // CryptoKey（取り出し不可）
  let salt = null;     // Uint8Array
  let data = null;     // { entries: [...] }
  let editingId = null;
  let lastActive = Date.now();
  let clipTimer = null;

  // ---- Base64 ----
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  // ---- 暗号 ----
  async function deriveKey(password, saltBytes, iterations) {
    const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptVault(k, saltBytes, obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12)); // 保存ごとに新しい IV
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, enc.encode(JSON.stringify(obj)));
    return {
      format: 'pwvault', version: 1,
      kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: KDF_ITERATIONS, salt: b64(saltBytes) },
      cipher: { name: 'AES-GCM', iv: b64(iv) },
      data: b64(ct),
      savedAt: new Date().toISOString(),
    };
  }

  // 失敗したら例外（パスワード違い・改ざん・壊れたファイル）
  async function openVault(record, password) {
    if (!record || record.format !== 'pwvault' || record.version !== 1) throw new Error('形式が違います');
    if (record.kdf.name !== 'PBKDF2' || record.kdf.hash !== 'SHA-256' || record.cipher.name !== 'AES-GCM') throw new Error('対応していない形式です');
    const iterations = record.kdf.iterations;
    if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 10000000) throw new Error('鍵の設定が不正です');
    const s = unb64(record.kdf.salt);
    const k = await deriveKey(password, s, iterations);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(record.cipher.iv) }, k, unb64(record.data));
    const obj = JSON.parse(dec.decode(pt));
    if (!obj || !Array.isArray(obj.entries)) throw new Error('中身が不正です');
    return { k, s, obj };
  }

  // ---- 保存 ----
  const loadRecord = () => { try { return JSON.parse(localStorage.getItem(STORE_KEY)); } catch { return null; } };

  async function persist() {
    const rec = await encryptVault(key, salt, data);
    localStorage.setItem(STORE_KEY, JSON.stringify(rec));
  }

  // ---- パスワード生成（偏りのない乱数） ----
  function randomInt(max) {
    const limit = Math.floor(0x100000000 / max) * max;
    const buf = new Uint32Array(1);
    do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
    return buf[0] % max;
  }
  function generatePassword(len, useSymbols) {
    const sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789'];
    if (useSymbols) sets.push('!#$%&*+-=?@_');
    const all = sets.join('');
    const out = sets.map((s) => s[randomInt(s.length)]); // 各種類を最低1文字
    while (out.length < len) out.push(all[randomInt(all.length)]);
    for (let i = out.length - 1; i > 0; i--) { const j = randomInt(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
    return out.join('');
  }

  // ---- 画面 ----
  function show(view) {
    for (const v of ['setup', 'lock', 'list', 'edit']) $('view-' + v).hidden = v !== view;
    $('menu').hidden = true;
  }

  let toastTimer = null;
  function toast(msg) {
    const t = $('toast');
    t.textContent = msg; t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, 2500);
  }

  function setBusy(form, busy) {
    for (const el of form.querySelectorAll('button, input')) el.disabled = busy;
  }

  function lock() {
    key = null; data = null; salt = null; editingId = null;
    $('unlock-pw').value = '';
    $('list').replaceChildren();
    for (const id of ['f-name', 'f-url', 'f-login', 'f-note', 'search']) $(id).value = '';
    setMasked(true);
    show(loadRecord() ? 'lock' : 'setup');
  }

  function renderList() {
    const q = $('search').value.trim().toLowerCase();
    const items = data.entries
      .filter((e) => !q || [e.name, e.url, e.note].some((x) => (x || '').toLowerCase().includes(q)))
      .sort((a, b) => a.name.localeCompare(b.name, 'ja'));
    const ul = $('list');
    ul.replaceChildren();
    for (const e of items) {
      // 利用者の入力は必ず textContent で表示する（HTML として解釈させない）
      const li = document.createElement('li');
      const info = document.createElement('div'); info.className = 'info';
      const name = document.createElement('div'); name.className = 'name'; name.textContent = e.name;
      const user = document.createElement('div'); user.className = 'user'; user.textContent = e.url || '';
      info.append(name, user);
      info.addEventListener('click', () => openEdit(e.id));
      const cp = document.createElement('button'); cp.textContent = '開く'; cp.title = 'ログイン情報を開く';
      cp.addEventListener('click', () => openEdit(e.id));
      li.append(info, cp);
      ul.append(li);
    }
    $('empty').hidden = data.entries.length > 0;
  }

  async function copy(text, label, sensitive) {
    if (!text) { toast(label + 'が空です'); return; }
    try {
      await navigator.clipboard.writeText(text);
      toast(label + 'をコピーしました' + (sensitive ? '（30秒後に消去）' : ''));
      if (sensitive) {
        clearTimeout(clipTimer);
        clipTimer = setTimeout(() => { navigator.clipboard.writeText('').catch(() => {}); }, CLIPBOARD_CLEAR_MS);
      }
    } catch { toast('コピーできませんでした'); }
  }

  // 旧形式（user / pass）の項目もログイン情報としてまとめて扱う
  function loginOf(e) {
    if (typeof e.login === 'string') return e.login;
    return [e.user ? 'ID: ' + e.user : '', e.pass ? 'PW: ' + e.pass : ''].filter(Boolean).join('\n');
  }

  let lastGenerated = null;
  function setMasked(masked) {
    $('f-login').classList.toggle('masked', masked);
    $('btn-show').textContent = masked ? '表示' : '隠す';
    $('login-lines').hidden = masked;
    if (masked) $('login-lines').replaceChildren(); else renderLines();
  }

  // 1行ずつコピーできる一覧。「ID: xxx」のような行は「:」の後ろだけをコピーする
  function renderLines() {
    const ul = $('login-lines');
    ul.replaceChildren();
    for (const line of $('f-login').value.split('\n')) {
      if (!line.trim()) continue;
      // 「ID: xxx」形式。https:// のような URL は行全体をコピーする
      const m0 = line.match(/^([^:：]{1,20})[:：]\s*(.+)$/);
      const m = m0 && !m0[2].startsWith('//') ? m0 : null;
      const value = m ? m[2] : line;
      const li = document.createElement('li');
      const span = document.createElement('span'); span.textContent = line;
      const b = document.createElement('button'); b.type = 'button'; b.textContent = 'コピー';
      b.addEventListener('click', () => copy(value, m ? m[1].trim() : 'この行', true));
      li.append(span, b);
      ul.append(li);
    }
  }

  function openEdit(id) {
    editingId = id;
    const e = id ? data.entries.find((x) => x.id === id) : null;
    $('edit-title').textContent = e ? '編集' : '追加';
    $('f-name').value = e ? e.name : '';
    $('f-url').value = e ? e.url : '';
    $('f-login').value = e ? loginOf(e) : '';
    setMasked(true);
    $('f-note').value = e ? e.note : '';
    $('btn-delete').hidden = !e;
    $('gen-opts').hidden = true;
    show('edit');
    if (!e) $('f-name').focus();
  }

  function downloadRecord() {
    const rec = loadRecord();
    if (!rec) return;
    const blob = new Blob([JSON.stringify(rec, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'pwvault-' + new Date().toISOString().slice(0, 10) + '.json';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    toast('暗号化したまま書き出しました');
  }

  async function readRecordFile(file) {
    if (!file || file.size > 5 * 1024 * 1024) throw new Error('ファイルが大きすぎます');
    return JSON.parse(await file.text());
  }

  // ---- イベント ----
  $('form-setup').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const pw = $('setup-pw').value, pw2 = $('setup-pw2').value;
    const msg = $('setup-msg');
    if (pw.length < MIN_MASTER_LEN) { msg.textContent = MIN_MASTER_LEN + '文字以上にしてください'; return; }
    if (pw !== pw2) { msg.textContent = '2つの入力が一致しません'; return; }
    msg.textContent = '';
    setBusy(ev.target, true);
    try {
      salt = crypto.getRandomValues(new Uint8Array(16));
      key = await deriveKey(pw, salt, KDF_ITERATIONS);
      data = { entries: [] };
      await persist();
      $('setup-pw').value = ''; $('setup-pw2').value = '';
      show('list'); renderList();
      toast('金庫を作りました');
    } catch (e) {
      msg.textContent = '作成に失敗しました: ' + e.message;
    } finally { setBusy(ev.target, false); }
  });

  $('form-unlock').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const msg = $('unlock-msg');
    msg.textContent = '確認中…';
    setBusy(ev.target, true);
    try {
      const r = await openVault(loadRecord(), $('unlock-pw').value);
      key = r.k; salt = r.s; data = r.obj;
      $('unlock-pw').value = ''; msg.textContent = '';
      lastActive = Date.now();
      show('list'); renderList();
    } catch {
      msg.textContent = 'マスターパスワードが違います';
      $('unlock-pw').value = '';
    } finally { setBusy(ev.target, false); $('unlock-pw').focus(); }
  });

  $('form-edit').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const entry = {
      id: editingId || crypto.randomUUID(),
      name: $('f-name').value.trim(),
      url: $('f-url').value.trim(),
      login: $('f-login').value,
      note: $('f-note').value,
      updatedAt: new Date().toISOString(),
    };
    const i = data.entries.findIndex((x) => x.id === entry.id);
    if (i >= 0) data.entries[i] = entry; else data.entries.push(entry);
    await persist();
    show('list'); renderList();
    toast('保存しました');
  });

  $('btn-delete').addEventListener('click', async () => {
    const e = data.entries.find((x) => x.id === editingId);
    if (!e || !confirm('「' + e.name + '」を削除します。元に戻せません。')) return;
    data.entries = data.entries.filter((x) => x.id !== editingId);
    await persist();
    show('list'); renderList();
    toast('削除しました');
  });

  $('btn-cancel').addEventListener('click', () => { show('list'); renderList(); });
  $('btn-add').addEventListener('click', () => openEdit(null));
  $('btn-lock').addEventListener('click', lock);
  $('search').addEventListener('input', renderList);
  $('btn-menu').addEventListener('click', () => { $('menu').hidden = !$('menu').hidden; });

  $('btn-show').addEventListener('click', () => setMasked(!$('f-login').classList.contains('masked')));
  $('f-login').addEventListener('input', () => { if (!$('f-login').classList.contains('masked')) renderLines(); });
  const regen = () => {
    const len = Math.min(64, Math.max(8, parseInt($('g-len').value, 10) || 20));
    const ta = $('f-login');
    const pw = generatePassword(len, $('g-sym').checked);
    // 直前に追記した生成パスワードは置き換える（作り直し用）
    if (lastGenerated && ta.value.endsWith(lastGenerated)) ta.value = ta.value.slice(0, -lastGenerated.length) + pw;
    else ta.value = ta.value + (ta.value && !ta.value.endsWith('\n') ? '\n' : '') + 'PW: ' + pw;
    lastGenerated = pw;
    setMasked(false);
  };
  $('btn-gen').addEventListener('click', () => { lastGenerated = null; $('gen-opts').hidden = false; regen(); });
  $('btn-regen').addEventListener('click', regen);
  $('g-len').addEventListener('change', regen);
  $('g-sym').addEventListener('change', regen);

  $('btn-export').addEventListener('click', downloadRecord);

  // 一覧から: 控えファイルで置き換え
  $('import-file').addEventListener('change', async (ev) => {
    const file = ev.target.files[0]; ev.target.value = '';
    if (!file) return;
    try {
      const rec = await readRecordFile(file);
      const pw = prompt('控えファイルを作った時のマスターパスワードを入力してください');
      if (pw === null) return;
      const r = await openVault(rec, pw);
      if (!confirm('今の中身（' + data.entries.length + '件）を、控えファイルの中身（' + r.obj.entries.length + '件）で置き換えます。よろしいですか？')) return;
      localStorage.setItem(STORE_KEY, JSON.stringify(rec));
      key = r.k; salt = r.s; data = r.obj;
      renderList(); $('menu').hidden = true;
      toast('読み込みました（以後のマスターパスワードは控えファイルのもの）');
    } catch { toast('読み込めませんでした（パスワード違いかファイル不正）'); }
  });

  // 初回画面から: 控えファイルで始める
  $('setup-import-file').addEventListener('change', async (ev) => {
    const file = ev.target.files[0]; ev.target.value = '';
    if (!file) return;
    try {
      const rec = await readRecordFile(file);
      const pw = prompt('控えファイルを作った時のマスターパスワードを入力してください');
      if (pw === null) return;
      const r = await openVault(rec, pw);
      localStorage.setItem(STORE_KEY, JSON.stringify(rec));
      key = r.k; salt = r.s; data = r.obj;
      show('list'); renderList();
      toast(r.obj.entries.length + '件を読み込みました');
    } catch { $('setup-msg').textContent = '読み込めませんでした（パスワード違いかファイル不正）'; }
  });

  $('btn-change-pw').addEventListener('click', async () => {
    const cur = prompt('今のマスターパスワード');
    if (cur === null) return;
    try { await openVault(loadRecord(), cur); } catch { toast('今のマスターパスワードが違います'); return; }
    const next = prompt('新しいマスターパスワード（' + MIN_MASTER_LEN + '文字以上）');
    if (next === null) return;
    if (next.length < MIN_MASTER_LEN) { toast(MIN_MASTER_LEN + '文字以上にしてください'); return; }
    if (prompt('新しいマスターパスワードをもう一度') !== next) { toast('一致しません。変更していません'); return; }
    salt = crypto.getRandomValues(new Uint8Array(16));
    key = await deriveKey(next, salt, KDF_ITERATIONS);
    await persist();
    $('menu').hidden = true;
    toast('変更しました。古い控えファイルは古いパスワードのままです');
  });

  $('btn-wipe').addEventListener('click', () => {
    if (!confirm('この端末から金庫を消します。控えファイルがなければ二度と戻せません。')) return;
    if (prompt('消す場合は「削除」と入力してください') !== '削除') return;
    localStorage.removeItem(STORE_KEY);
    lock();
    toast('この端末から消しました');
  });

  // ---- 自動ロック（裏に回っていた時間も数える） ----
  for (const t of ['pointerdown', 'keydown', 'input', 'scroll']) {
    document.addEventListener(t, () => { lastActive = Date.now(); }, { passive: true, capture: true });
  }
  const checkIdle = () => { if (key && Date.now() - lastActive > AUTO_LOCK_MS) lock(); };
  setInterval(checkIdle, 15000);
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') checkIdle(); });

  // ---- 起動 ----
  if (!window.isSecureContext || !crypto.subtle) {
    document.body.textContent = 'このページは https か localhost で開いてください（暗号機能が使えません）。';
    return;
  }
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().then((ok) => {
    $('storage-note').textContent = ok ? '保存データは自動削除されにくい設定です。' : 'ブラウザが保存データを消す場合があります。定期的に控えファイルを書き出してください。';
  });
  $('app-version').textContent = APP_VERSION;
  setupUpdates();
  lock();

  // ---- 更新（利用者が押したときだけ新しい版に切り替える） ----
  function setupUpdates() {
    if (!('serviceWorker' in navigator)) { $('btn-check-update').hidden = true; return; }
    let reg = null;
    let userRequested = false;
    const showWaiting = () => {
      if (reg && reg.waiting && navigator.serviceWorker.controller) {
        $('btn-apply-update').hidden = false;
        $('btn-check-update').hidden = true;
      }
    };
    navigator.serviceWorker.register('sw.js').then((r) => {
      reg = r;
      showWaiting();
      r.addEventListener('updatefound', () => {
        const w = r.installing;
        if (w) w.addEventListener('statechange', () => { if (w.state === 'installed') showWaiting(); });
      });
    }).catch(() => { $('btn-check-update').hidden = true; });

    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (userRequested) location.reload();
    });

    $('btn-check-update').addEventListener('click', async () => {
      if (!reg) return;
      toast('確認しています…');
      try {
        await reg.update();
        // 新しい版が見つかった場合は installing → installed を待つ
        const w = reg.installing || reg.waiting;
        if (!w) { toast('最新の版です（' + APP_VERSION + '）'); return; }
        if (w.state !== 'installed') {
          await new Promise((res) => w.addEventListener('statechange', () => { if (w.state === 'installed' || w.state === 'redundant') res(); }));
        }
        showWaiting();
        toast(reg.waiting ? '新しい版があります。「新しい版に更新する」を押してください' : '最新の版です（' + APP_VERSION + '）');
      } catch { toast('確認できませんでした（オフライン？）'); }
    });

    $('btn-apply-update').addEventListener('click', () => {
      if (!reg || !reg.waiting) return;
      if (!confirm('新しい版に切り替えて再読み込みします。金庫はロックされます。')) return;
      userRequested = true;
      reg.waiting.postMessage('skipWaiting');
    });
  }
})();
