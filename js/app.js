// app.js
// Satu-satunya file yang menyentuh DOM: membaca input, memanggil modul logika
// (matrix.js, cipher.js, attack.js), lalu merender hasilnya.
// Semua teks dari pengguna dimasukkan lewat textContent / node teks, bukan innerHTML.

import { validasiKunci, MODULUS } from './matrix.js';
import { enkripsi, dekripsi, angkaKeHuruf } from './cipher.js';
import { serangKnownPlaintext } from './attack.js';

const MAKS_PASANGAN = 5;
const MIN_PASANGAN = 2;

const $ = (id) => document.getElementById(id);

/** Membuat elemen DOM. Argumen anak berupa string otomatis menjadi node teks. */
function el(tag, attrs = {}, ...anak) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const a of anak.flat()) if (a != null) e.append(a);
  return e;
}

/* ---------- Tampilan matriks ---------- */

function elMatriks(M, label) {
  const grid = el('span', { class: 'matrix', role: 'img', 'aria-label': `[[${M[0]}], [${M[1]}]]` });
  for (const baris of M) for (const e of baris) grid.append(el('span', {}, String(e)));
  return el('div', { class: 'matrix-row' }, label ? el('span', { class: 'name' }, `${label} =`) : null, grid);
}

/* ---------- Bagian 1: kunci dan mode ---------- */

const idKunci = [['k00', 'k01'], ['k10', 'k11']];

function angkaDari(id) {
  const teks = $(id).value.trim();
  return teks === '' ? NaN : Number(teks);
}

function bacaKunci() {
  return idKunci.map((baris) => baris.map(angkaDari));
}

function isiKunci(K) {
  idKunci.forEach((baris, i) => baris.forEach((id, j) => { $(id).value = String(K[i][j]); }));
  renderStatusKunci();
  sembunyikanHasil();
}

function renderStatusKunci() {
  const box = $('status-kunci');
  box.replaceChildren();
  const adaKosong = idKunci.flat().some((id) => $(id).value.trim() === '');
  const semuaKosong = idKunci.flat().every((id) => $(id).value.trim() === '');
  if (semuaKosong) return;
  if (adaKosong) {
    box.append(el('span', { class: 'muted' }, 'Isi semua elemen dengan bilangan bulat.'));
    return;
  }

  const v = validasiKunci(bacaKunci());
  if (!v.ok) {
    box.append(
      el('span', { class: 'label label-danger' }, 'Tidak valid'),
      el('span', { class: 'bad' }, v.pesan));
    return;
  }
  box.append(
    el('span', { class: 'label label-success' }, 'Valid'),
    el('span', { class: 'mono muted' }, `det = ${v.det} · gcd(${v.det}, ${MODULUS}) = ${v.gcd}`));
  for (const c of v.catatan) box.append(el('span', { class: 'muted' }, c));
}

function modeAktif() {
  return document.querySelector('input[name="mode"]:checked').value;
}

function perbaruiMode() {
  const enc = modeAktif() === 'enkripsi';
  $('label-pesan').textContent = enc ? 'Pesan (plaintext)' : 'Ciphertext';
  $('pesan').placeholder = enc
    ? 'Ketik pesan di sini, misalnya: HI YA'
    : 'Tempel ciphertext di sini, misalnya: R%KEZX';
  $('btn-proses').textContent = enc ? 'Enkripsi' : 'Dekripsi';
  sembunyikanHasil();
}

/* ---------- Bagian 2 dan 3: hasil dan langkah ---------- */

function sembunyikanHasil() {
  $('hasil').hidden = true;
  $('hasil').replaceChildren();
  $('box-langkah').hidden = true;
  $('langkah').replaceChildren();
}

async function salin(teks, tombol) {
  const asli = tombol.textContent;
  try {
    await navigator.clipboard.writeText(teks);
    tombol.textContent = 'Tersalin';
  } catch {
    tombol.textContent = 'Gagal menyalin';
  }
  setTimeout(() => { tombol.textContent = asli; }, 1500);
}

function tabelLangkah(langkah, M) {
  const baris = langkah.map((l) => {
    const perkalian = el('td', {}, ...M.map((r, i) =>
      el('div', { class: 'line' }, `${r[0]}·${l.vektor[0]} + ${r[1]}·${l.vektor[1]} = ${l.mentah[i]}`)));
    const modulo = el('td', {}, ...l.mod.map((m, i) =>
      el('div', { class: 'line' }, `${l.mentah[i]} mod ${MODULUS} = ${m} → ${angkaKeHuruf(m)}`)));
    return el('tr', {},
      el('td', {}, l.blok),
      el('td', {}, `(${l.vektor.join(', ')})`),
      perkalian,
      modulo,
      el('td', { class: 'out' }, l.keluaran));
  });
  return el('div', { class: 'table-wrap' },
    el('table', {},
      el('thead', {}, el('tr', {},
        ...['Blok', 'Angka', 'Perkalian matriks', `Mod ${MODULUS} → simbol`, 'Hasil'].map((h) => el('th', { scope: 'col' }, h)))),
      el('tbody', {}, ...baris)));
}

function renderHasil(mode, r) {
  const wadah = $('hasil');
  wadah.replaceChildren();
  wadah.hidden = false;
  $('box-langkah').hidden = true;
  $('langkah').replaceChildren();

  if (!r.ok) {
    wadah.append(el('div', { class: 'flash flash-danger', role: 'alert' }, r.pesan));
    return;
  }

  const enc = mode === 'enkripsi';
  const tombolSalin = el('button', { class: 'btn btn-sm', type: 'button' }, 'Salin');
  tombolSalin.addEventListener('click', () => salin(r.hasil, tombolSalin));

  wadah.append(
    el('div', { class: 'result-head' },
      el('h3', {}, enc ? 'Hasil enkripsi (ciphertext)' : 'Hasil dekripsi (plaintext)'),
      tombolSalin),
    el('pre', { class: 'output', id: 'output-teks' }, r.hasil),
  );
  for (const c of r.catatan) wadah.append(el('div', { class: 'flash flash-attention' }, c));

  const M = enc ? r.kunci : r.kunciInvers;
  wadah.append(elMatriks(M, enc ? 'K' : 'K⁻¹'));

  $('langkah').append(
    el('p', { class: 'muted steps-intro' },
      enc
        ? `Setiap blok 2 karakter dikalikan dengan K, lalu diambil sisa baginya terhadap ${MODULUS} (A–Z = 0–25, spasi/% = 26, padding/# = 27).`
        : `Setiap blok 2 karakter dikalikan dengan K⁻¹, lalu diambil sisa baginya terhadap ${MODULUS} (A–Z = 0–25, spasi/% = 26, padding/# = 27).`),
    tabelLangkah(r.langkah, M),
  );
  $('box-langkah').hidden = false;
}

function proses() {
  try {
    const mode = modeAktif();
    const K = bacaKunci();
    const teks = $('pesan').value;
    renderHasil(mode, mode === 'enkripsi' ? enkripsi(teks, K) : dekripsi(teks, K));
  } catch (err) {
    renderHasil(modeAktif(), { ok: false, pesan: 'Terjadi kesalahan tak terduga. Muat ulang halaman dan coba lagi.' });
    console.error(err);
  }
}

function hapusSemua() {
  for (const id of idKunci.flat()) $(id).value = '';
  $('pesan').value = '';
  renderStatusKunci();
  sembunyikanHasil();
}

/* ---------- Bagian 4: known-plaintext attack ---------- */

function nomorUlang() {
  const baris = [...$('pasangan-list').children];
  baris.forEach((b, i) => {
    b.querySelector('.no').textContent = `${i + 1}.`;
    b.querySelector('.plain-input').setAttribute('aria-label', `Plaintext pasangan ${i + 1}`);
    b.querySelector('.cipher-input').setAttribute('aria-label', `Ciphertext pasangan ${i + 1}`);
    b.querySelector('.hapus').hidden = baris.length <= MIN_PASANGAN;
  });
  $('btn-tambah').disabled = baris.length >= MAKS_PASANGAN;
}

function tambahPasangan(plain = '', cipher = '') {
  const baris = el('div', { class: 'pair' },
    el('span', { class: 'no' }),
    el('input', { type: 'text', class: 'plain-input', placeholder: 'HI', autocomplete: 'off', spellcheck: 'false', value: plain }),
    el('span', { class: 'arrow', 'aria-hidden': 'true' }, '→'),
    el('input', { type: 'text', class: 'cipher-input', placeholder: 'R%', autocomplete: 'off', spellcheck: 'false', value: cipher }),
    el('button', {
      class: 'btn btn-sm hapus', type: 'button', 'aria-label': 'Hapus pasangan',
      onclick: () => { baris.remove(); nomorUlang(); },
    }, '✕'),
  );
  $('pasangan-list').append(baris);
  nomorUlang();
}

function bacaPasangan() {
  return [...$('pasangan-list').children].map((b) => ({
    plaintext: b.querySelector('.plain-input').value,
    ciphertext: b.querySelector('.cipher-input').value,
  }));
}

function nilaiLangkah(nilai) {
  if (Array.isArray(nilai)) return elMatriks(nilai);
  return el('span', { class: 'val' }, String(nilai));
}

function renderSerang(r) {
  const wadah = $('hasil-serang');
  wadah.replaceChildren();
  wadah.hidden = false;

  if (!r.ok) {
    wadah.append(el('div', { class: 'flash flash-danger', role: 'alert' }, r.pesan));
    return;
  }

  const pakai = el('button', { class: 'btn btn-sm', type: 'button' }, 'Pakai kunci ini');
  pakai.addEventListener('click', () => {
    isiKunci(r.kunci);
    $('k00').scrollIntoView({ behavior: 'smooth', block: 'center' });
    $('k00').focus({ preventScroll: true });
  });

  wadah.append(
    el('div', { class: 'result-head' },
      el('h3', {}, 'Kunci yang ditemukan'),
      pakai),
    el('div', { class: 'status-row' },
      elMatriks(r.kunci, 'K'),
      r.terverifikasi
        ? el('span', { class: 'label label-success' }, 'Terverifikasi')
        : el('span', { class: 'label label-danger' }, 'Verifikasi gagal')),
  );
  for (const c of r.catatan) wadah.append(el('div', { class: 'flash flash-attention' }, c));

  wadah.append(
    el('h3', { class: 'section-title' }, 'Verifikasi (enkripsi ulang dengan K)'),
    el('div', { class: 'table-wrap' },
      el('table', {},
        el('thead', {}, el('tr', {},
          ...['Plaintext', 'Ciphertext diberikan', 'Hasil dengan K', 'Cocok'].map((h) => el('th', { scope: 'col' }, h)))),
        el('tbody', {}, ...r.verifikasi.map((v) =>
          el('tr', {},
            el('td', {}, v.plaintext),
            el('td', {}, v.diharapkan),
            el('td', {}, v.hasil),
            el('td', { class: v.cocok ? 'ok' : 'bad' }, v.cocok ? '✓ cocok' : '✗ beda')))))),
    el('h3', { class: 'section-title' }, 'Langkah perhitungan'),
    el('ul', { class: 'attack-steps' }, ...r.langkah.map((l) =>
      el('li', {}, el('span', { class: 'judul' }, l.judul), nilaiLangkah(l.nilai)))),
  );
}

function serang() {
  try {
    renderSerang(serangKnownPlaintext(bacaPasangan()));
  } catch (err) {
    renderSerang({ ok: false, pesan: 'Terjadi kesalahan tak terduga. Muat ulang halaman dan coba lagi.' });
    console.error(err);
  }
}

/* ---------- Inisialisasi ---------- */

for (const id of idKunci.flat()) {
  $(id).addEventListener('input', () => {
    renderStatusKunci();
    sembunyikanHasil();
  });
}
for (const r of document.querySelectorAll('input[name="mode"]')) r.addEventListener('change', perbaruiMode);
$('btn-proses').addEventListener('click', proses);
$('btn-hapus').addEventListener('click', hapusSemua);
$('btn-tambah').addEventListener('click', () => tambahPasangan());
$('btn-serang').addEventListener('click', serang);

// Ctrl/Cmd + Enter di kotak pesan menjalankan proses.
$('pesan').addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') proses();
});

for (let i = 0; i < MIN_PASANGAN; i++) tambahPasangan();
renderStatusKunci();
perbaruiMode();