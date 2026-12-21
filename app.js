'use strict';
// パスワード金庫（試作版 段階1）
// 暗号化・復号はすべてこの端末のブラウザ内で行い、外部へは何も送信しない。
// 設計は ../notes/セキュリティ設計.md を参照。

(() => {
  const APP_VERSION = '1.3.0'; // sw.js の VERSION と揃える
  const STORE_KEY = 'pwvault.v1';
  const KDF_ITERATIONS = 600000;     // PBKDF2-SHA256
  const AUTO_LOCK_MS = 5 * 60 * 1000; // 無操作5分でロック
  const CLIPBOARD_CLEAR_MS = 30 * 1000;
  const MIN_MASTER_LEN = 12;

  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const $ = (id) => document.getElementById(id);

  // ---- 状態（ロック中は vk・keys・data を null にする） ----
  // 構成: 中身は乱数の「金庫の鍵」(vk) で暗号化する。vk は
  //   ・マスターパスワードから作った鍵 と
  //   ・回復キーから作った鍵
  // のそれぞれで包んで（暗号化して）保存する。どちらか一方があれば vk を取り出せる。
  let vk = null;       // 金庫の鍵（CryptoKey）
  let keys = null;     // { password: slot, recovery: slot|null }
  let data = null;     // { entries: [...] }
  let editingId = null;
  let lastActive = Date.now();
  let clipTimer = null;

  // ---- Base64 ----
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  // ---- 回復キー（Crockford Base32、32文字＝160ビット） ----
  const RK_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  function generateRecoveryKey() {
    let out = '';
    for (let i = 0; i < 32; i++) out += RK_ALPHABET[randomInt(32)];
    return out;
  }
  const formatRecoveryKey = (rk) => rk.match(/.{4}/g).join('-');
  // 書き写しの揺れを吸収する（小文字、空白・ハイフン、O と 0、I・L と 1）
  function normalizeRecoveryKey(input) {
    const s = String(input || '').toUpperCase().replace(/[\s\-ー－]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
    return /^[0-9A-HJKMNP-TV-Z]{32}$/.test(s) ? s : null;
  }

  // ---- 暗号 ----
  async function pbkdf2(password, saltBytes, iterations, usages) {
    const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations },
      base, { name: 'AES-GCM', length: 256 }, false, usages
    );
  }
  async function hkdf(secret, saltBytes) {
    const base = await crypto.subtle.importKey('raw', enc.encode(secret), 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: enc.encode('pwvault-recovery') },
      base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']
    );
  }
  const newVaultKey = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);

  async function wrapWith(kek, key) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const wrapped = await crypto.subtle.wrapKey('raw', key, kek, { name: 'AES-GCM', iv });
    return { iv: b64(iv), wrapped: b64(wrapped) };
  }
  const unwrapWith = (kek, slot) => crypto.subtle.unwrapKey(
    'raw', unb64(slot.wrapped), kek, { name: 'AES-GCM', iv: unb64(slot.iv) },
    { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']
  );

  async function passwordSlot(key, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const kek = await pbkdf2(password, salt, KDF_ITERATIONS, ['wrapKey', 'unwrapKey']);
    return { kdf: 'PBKDF2-SHA256', iterations: KDF_ITERATIONS, salt: b64(salt), ...(await wrapWith(kek, key)) };
  }
  async function recoverySlot(key, rk) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const kek = await hkdf(rk, salt);
    return { kdf: 'HKDF-SHA256', salt: b64(salt), ...(await wrapWith(kek, key)) };
  }

  function checkIterations(n) {
    if (!Number.isInteger(n) || n < 100000 || n > 10000000) throw new Error('鍵の設定が不正です');
  }

  async function decryptData(key, record) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(record.cipher.iv) }, key, unb64(record.data));
    const obj = JSON.parse(dec.decode(pt));
    if (!obj || !Array.isArray(obj.entries)) throw new Error('中身が不正です');
    return obj;
  }

  function checkRecord(record) {
    if (!record || record.format !== 'pwvault' || ![1, 2].includes(record.version)) throw new Error('形式が違います');
    if (!record.cipher || record.cipher.name !== 'AES-GCM') throw new Error('対応していない形式です');
  }

  // マスターパスワードで開く。失敗したら例外（パスワード違い・改ざん・壊れたファイル）
  // 旧形式（version 1）は開いたうえで新形式に作り直す（回復キーはまだ無い状態）
  async function openWithPassword(record, password) {
    checkRecord(record);
    if (record.version === 1) {
      if (record.kdf.name !== 'PBKDF2' || record.kdf.hash !== 'SHA-256') throw new Error('対応していない形式です');
      checkIterations(record.kdf.iterations);
      const oldKey = await pbkdf2(password, unb64(record.kdf.salt), record.kdf.iterations, ['decrypt']);
      const obj = await decryptData(oldKey, record);
      const key = await newVaultKey();
      return { vk: key, keys: { password: await passwordSlot(key, password), recovery: null }, obj, upgraded: true };
    }
    const slot = record.keys && record.keys.password;
    if (!slot || slot.kdf !== 'PBKDF2-SHA256') throw new Error('対応していない形式です');
    checkIterations(slot.iterations);
    const kek = await pbkdf2(password, unb64(slot.salt), slot.iterations, ['wrapKey', 'unwrapKey']);
    const key = await unwrapWith(kek, slot);
    return { vk: key, keys: { ...record.keys }, obj: await decryptData(key, record), upgraded: false };
  }

  // 回復キーで開く（version 2 で回復キーを発行済みの金庫のみ）
  async function openWithRecovery(record, rk) {
    checkRecord(record);
    const slot = record.version === 2 && record.keys && record.keys.recovery;
    if (!slot || slot.kdf !== 'HKDF-SHA256') throw new Error('回復キーが設定されていません');
    const kek = await hkdf(rk, unb64(slot.salt));
    const key = await unwrapWith(kek, slot);
    return { vk: key, keys: { ...record.keys }, obj: await decryptData(key, record) };
  }

  // ---- 保存 ----
  const loadRecord = () => { try { return JSON.parse(localStorage.getItem(STORE_KEY)); } catch { return null; } };

  async function persist() {
    const iv = crypto.getRandomValues(new Uint8Array(12)); // 保存ごとに新しい IV
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, vk, enc.encode(JSON.stringify(data)));
    const rec = {
      format: 'pwvault', version: 2,
      keys,
      cipher: { name: 'AES-GCM', iv: b64(iv) },
      data: b64(ct),
      savedAt: new Date().toISOString(),
    };
    localStorage.setItem(STORE_KEY, JSON.stringify(rec));
  }

  // 開けた結果を状態に入れる
  function adopt(r) { vk = r.vk; keys = r.keys; data = r.obj; lastActive = Date.now(); }

  // 回復キーを作って保存し、書き写す画面を出す
  async function issueRecoveryKey(after) {
    const rk = generateRecoveryKey();
    keys = { ...keys, recovery: await recoverySlot(vk, rk) };
    await persist();
    showRecoveryKey(rk, after);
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
    for (const v of ['setup', 'lock', 'list', 'edit', 'rk', 'recover']) $('view-' + v).hidden = v !== view;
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
    vk = null; keys = null; data = null; editingId = null;
    $('unlock-pw').value = '';
    $('rk-text').textContent = '';
    for (const id of ['recover-key', 'recover-pw', 'recover-pw2']) $(id).value = '';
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

  // 回復キーの表示画面。書き写したことを確認してから先へ進む
  let rkAfter = null;
  function showRecoveryKey(rk, after) {
    $('rk-text').textContent = formatRecoveryKey(rk);
    $('rk-done').checked = false;
    $('btn-rk-next').disabled = true;
    rkAfter = after;
    show('rk');
  }
  function goList() { show('list'); renderList(); updateRecoveryNote(); }
  function updateRecoveryNote() {
    const has = !!(keys && keys.recovery);
    $('rk-status').textContent = has ? '回復キー: 発行済み' : '回復キー: 未発行（マスターパスワードを忘れると開けません）';
    $('btn-reissue-rk').textContent = has ? '回復キーを作り直す' : '回復キーを発行する';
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
      vk = await newVaultKey();
      keys = { password: await passwordSlot(vk, pw), recovery: null };
      data = { entries: [] };
      $('setup-pw').value = ''; $('setup-pw2').value = '';
      await issueRecoveryKey(() => { goList(); toast('金庫を作りました'); });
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
      const r = await openWithPassword(loadRecord(), $('unlock-pw').value);
      adopt(r);
      $('unlock-pw').value = ''; msg.textContent = '';
      if (r.upgraded) {
        // 旧形式から作り直した場合は、そのまま回復キーを発行する
        await issueRecoveryKey(() => { goList(); toast('回復キーに対応した形式に更新しました'); });
      } else goList();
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
    goList();
    toast('保存しました');
  });

  $('btn-delete').addEventListener('click', async () => {
    const e = data.entries.find((x) => x.id === editingId);
    if (!e || !confirm('「' + e.name + '」を削除します。元に戻せません。')) return;
    data.entries = data.entries.filter((x) => x.id !== editingId);
    await persist();
    goList();
    toast('削除しました');
  });

  $('btn-cancel').addEventListener('click', goList);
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
      const r = await openFileInteractive(rec);
      if (!r) return;
      if (!confirm('今の中身（' + data.entries.length + '件）を、控えファイルの中身（' + r.obj.entries.length + '件）で置き換えます。よろしいですか？')) return;
      adopt(r);
      await persist();
      if (!keys.recovery) await issueRecoveryKey(() => { goList(); toast('読み込みました'); });
      else { goList(); toast('読み込みました（以後のマスターパスワードは控えファイルのもの）'); }
    } catch { toast('読み込めませんでした（パスワード違いかファイル不正）'); }
  });

  // 初回画面から: 控えファイルで始める
  $('setup-import-file').addEventListener('change', async (ev) => {
    const file = ev.target.files[0]; ev.target.value = '';
    if (!file) return;
    try {
      const rec = await readRecordFile(file);
      const r = await openFileInteractive(rec);
      if (!r) return;
      adopt(r);
      await persist();
      const done = () => { goList(); toast(r.obj.entries.length + '件を読み込みました'); };
      if (!keys.recovery) await issueRecoveryKey(done); else done();
    } catch { $('setup-msg').textContent = '読み込めませんでした（パスワード違いかファイル不正）'; }
  });

  // 控えファイルを開く。マスターパスワードの代わりに回復キーも使える（その場合は新しいマスターパスワードを決める）
  async function openFileInteractive(rec) {
    const secret = prompt('控えファイルを作った時のマスターパスワード（忘れた場合は回復キー）を入力してください');
    if (secret === null) return null;
    try { return await openWithPassword(rec, secret); } catch (e) {
      const rk = normalizeRecoveryKey(secret);
      if (!rk) throw e;
      const r = await openWithRecovery(rec, rk);
      const next = askNewPassword();
      if (!next) return null;
      r.keys = { ...r.keys, password: await passwordSlot(r.vk, next) };
      return r;
    }
  }

  function askNewPassword() {
    const next = prompt('新しいマスターパスワード（' + MIN_MASTER_LEN + '文字以上）');
    if (next === null) return null;
    if (next.length < MIN_MASTER_LEN) { toast(MIN_MASTER_LEN + '文字以上にしてください'); return null; }
    if (prompt('新しいマスターパスワードをもう一度') !== next) { toast('一致しません。変更していません'); return null; }
    return next;
  }

  $('btn-change-pw').addEventListener('click', async () => {
    const cur = prompt('今のマスターパスワード');
    if (cur === null) return;
    try { await openWithPassword(loadRecord(), cur); } catch { toast('今のマスターパスワードが違います'); return; }
    const next = askNewPassword();
    if (!next) return;
    keys = { ...keys, password: await passwordSlot(vk, next) };
    await persist();
    $('menu').hidden = true;
    toast('変更しました。古い控えファイルは古いパスワードのままです');
  });

  $('btn-reissue-rk').addEventListener('click', async () => {
    if (keys.recovery && !confirm('新しい回復キーを作ります。今の回復キーは使えなくなります（書き出し済みの控えファイルでは古い回復キーが有効なままです）。')) return;
    await issueRecoveryKey(() => { goList(); toast('回復キーを保存しました'); });
  });

  // 回復キーの画面
  $('rk-done').addEventListener('change', () => { $('btn-rk-next').disabled = !$('rk-done').checked; });
  $('btn-rk-print').addEventListener('click', () => window.print());
  $('btn-rk-next').addEventListener('click', () => {
    $('rk-text').textContent = '';
    const f = rkAfter; rkAfter = null;
    if (f) f(); else goList();
  });

  // マスターパスワードを忘れた: 回復キーで開いて新しいパスワードを決める
  $('btn-forgot').addEventListener('click', () => {
    const rec = loadRecord();
    if (!(rec && rec.version === 2 && rec.keys && rec.keys.recovery)) {
      alert('この金庫には回復キーが設定されていません。マスターパスワードを思い出せない場合は開けません。');
      return;
    }
    $('recover-msg').textContent = '';
    show('recover');
    $('recover-key').focus();
  });
  $('btn-recover-cancel').addEventListener('click', lock);
  $('form-recover').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const msg = $('recover-msg');
    const rk = normalizeRecoveryKey($('recover-key').value);
    const pw = $('recover-pw').value, pw2 = $('recover-pw2').value;
    if (!rk) { msg.textContent = '回復キーは 32文字（4文字ずつ8組）です。書き写しを確認してください'; return; }
    if (pw.length < MIN_MASTER_LEN) { msg.textContent = '新しいマスターパスワードは' + MIN_MASTER_LEN + '文字以上にしてください'; return; }
    if (pw !== pw2) { msg.textContent = '新しいマスターパスワードが一致しません'; return; }
    msg.textContent = '確認中…';
    setBusy(ev.target, true);
    try {
      const r = await openWithRecovery(loadRecord(), rk);
      adopt(r);
      keys = { ...keys, password: await passwordSlot(vk, pw) };
      await persist();
      for (const id of ['recover-key', 'recover-pw', 'recover-pw2']) $(id).value = '';
      msg.textContent = '';
      goList();
      toast('新しいマスターパスワードを設定しました');
    } catch {
      msg.textContent = '回復キーが違います';
    } finally { setBusy(ev.target, false); }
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
  const checkIdle = () => { if (vk && Date.now() - lastActive > AUTO_LOCK_MS) lock(); };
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
