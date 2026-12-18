import { test } from 'node:test';
import assert from 'node:assert/strict';
import { normalisasi, transform, enkripsi, dekripsi } from '../js/cipher.js';
import { validasiKunci } from '../js/matrix.js';

const K = [[3, 3], [2, 5]];

// Generator acak yang deterministik (mulberry32) agar test bisa diulang.
function buatAcak(seed) {
  let a = seed;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test('normalisasi: spasi menjadi %, huruf kapital, buang non-huruf, padding #', () => {
  const r = normalisasi('hi ya!');
  assert.equal(r.ok, true);
  assert.equal(r.teks, 'HI%YA#');
  assert.equal(r.dipadding, true);
  assert.equal(r.adaDibuang, true);
});

test('normalisasi: jumlah karakter genap termasuk spasi tidak diberi padding', () => {
  const r = normalisasi('hi there');
  assert.equal(r.ok, true);
  assert.equal(r.teks, 'HI%THERE');
  assert.equal(r.dipadding, false);
  assert.equal(r.adaDibuang, false);
});

test('normalisasi: tanpa padding untuk plaintext mentah', () => {
  const r = normalisasi('abc', { padding: false });
  assert.equal(r.teks, 'ABC');
  assert.equal(r.dipadding, false);
});

test('normalisasi: angka, tanda baca, #, dan huruf non-ASCII dibuang dari plaintext', () => {
  assert.equal(normalisasi('a1b2-c3#éßñd').teks, 'ABCD');
  assert.equal(normalisasi('a1 b2#c').teks, 'A%BC');
});

test('normalisasi: mode ciphertext mempertahankan % dan #', () => {
  const r = normalisasi('r%# !', { mode: 'ciphertext' });
  assert.equal(r.ok, true);
  assert.equal(r.teks, 'R%#');
  assert.equal(r.dipadding, false);
  assert.equal(r.adaDibuang, true);
});

test('normalisasi: pesan kosong tanpa huruf/spasi ditolak', () => {
  for (const t of ['', '123!?', 'éß', '###']) {
    const r = normalisasi(t);
    assert.equal(r.ok, false);
    assert.match(r.pesan, /minimal satu huruf/);
  }
  assert.equal(normalisasi(null).ok, false);
});

test('vektor tetap: "HI" dengan K = [[3,3],[2,5]] menghasilkan "R%"', () => {
  const r = enkripsi('HI', K);
  assert.equal(r.ok, true);
  assert.equal(r.hasil, 'R%');
  assert.deepEqual(r.langkah, [
    { blok: 'HI', vektor: [7, 8], mentah: [45, 54], mod: [17, 26], keluaran: 'R%' },
  ]);
});

test('dekripsi: "R%" kembali menjadi "HI" dan menyertakan K^-1', () => {
  const r = dekripsi('R%', K);
  assert.equal(r.ok, true);
  assert.equal(r.hasil, 'HI');
  assert.equal(r.paddingDihapus, false);
  assert.deepEqual(r.kunciInvers, [[13, 9], [6, 19]]);
});

test('transform: dipakai bersama oleh enkripsi dan dekripsi', () => {
  const t = transform('HI', K);
  assert.equal(t.hasil, 'R%');
  assert.equal(transform('HI', [[1, 0], [0, 1]]).hasil, 'HI'); // matriks identitas
});

test('transform: panjang ganjil ditolak', () => {
  assert.equal(transform('ABC', K).ok, false);
});

test('enkripsi: spasi diubah ke % dan padding # dicatat', () => {
  const r = enkripsi('hi ya!', K);
  assert.equal(r.ok, true);
  assert.equal(r.teksNormal, 'HI%YA#');
  assert.equal(r.hasil, 'R%KEZX');
  assert.ok(r.catatan.some((c) => /Padding #/.test(c)));
  assert.ok(r.catatan.some((c) => /dibuang/.test(c)));
});

test('round-trip: spasi kembali utuh dan padding # dihapus otomatis', () => {
  const enc = enkripsi('hi ya!', K);
  const dec = dekripsi(enc.hasil, K);
  assert.equal(dec.ok, true);
  assert.equal(dec.hasil, 'HI YA');
  assert.equal(dec.hasilMentah, 'HI%YA#');
  assert.equal(dec.paddingDihapus, true);
  assert.ok(dec.catatan.some((c) => /Padding #/.test(c)));
});

test('round-trip: huruf X di akhir pesan tidak lagi ambigu', () => {
  const encGanjil = enkripsi('BOX', K);
  const decGanjil = dekripsi(encGanjil.hasil, K);
  assert.equal(decGanjil.hasil, 'BOX');
  assert.equal(decGanjil.paddingDihapus, true);

  const encGenap = enkripsi('BOXX', K);
  const decGenap = dekripsi(encGenap.hasil, K);
  assert.equal(decGenap.hasil, 'BOXX');
  assert.equal(decGenap.paddingDihapus, false);
});

test('round-trip: 150 kunci valid acak dan pesan acak (huruf + spasi)', () => {
  const acak = buatAcak(2024);
  const sumber = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ ';
  let diuji = 0;
  while (diuji < 150) {
    const kunci = [
      [Math.floor(acak() * 28), Math.floor(acak() * 28)],
      [Math.floor(acak() * 28), Math.floor(acak() * 28)],
    ];
    if (!validasiKunci(kunci).ok) continue;
    const panjang = 1 + Math.floor(acak() * 40);
    let pesan = '';
    for (let i = 0; i < panjang; i++) {
      pesan += sumber[Math.floor(acak() * sumber.length)];
    }
    const enc = enkripsi(pesan, kunci);
    const dec = dekripsi(enc.hasil, kunci);
    assert.equal(dec.hasil, pesan);
    diuji++;
  }
});

test('round-trip: kunci dengan elemen negatif dan > 27', () => {
  const kunci = [[-25, 31], [2, 33]]; // setara [[3,3],[2,5]] mod 28
  assert.equal(enkripsi('HI', kunci).hasil, 'R%');
  assert.equal(dekripsi('R%', kunci).hasil, 'HI');
});

test('kunci tidak valid ditolak untuk enkripsi dan dekripsi', () => {
  for (const kunci of [[[1, 0], [0, 2]], [[1, 0], [0, 7]], [[2, 4], [1, 2]]]) {
    assert.equal(enkripsi('HI', kunci).ok, false);
    assert.equal(dekripsi('R%', kunci).ok, false);
  }
});

test('dekripsi: ciphertext berjumlah ganjil ditolak', () => {
  const r = dekripsi('R%A', K);
  assert.equal(r.ok, false);
  assert.match(r.pesan, /genap/);
  assert.match(r.pesan, /3 karakter/);
});

test('dekripsi tidak menambahkan catatan padding jika panjang asli genap', () => {
  const dec = dekripsi('R%', K);
  assert.equal(dec.catatan.length, 0);
});

test('input kosong atau tanpa karakter valid ditolak', () => {
  assert.equal(enkripsi('', K).ok, false);
  assert.equal(enkripsi('123', K).ok, false);
  assert.equal(dekripsi('!!', K).ok, false);
});

test('kinerja: enkripsi 1.000 karakter di bawah 100 ms', () => {
  const pesan = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ '.repeat(38).slice(0, 1000);
  const mulai = performance.now();
  const r = enkripsi(pesan, K);
  const lama = performance.now() - mulai;
  assert.equal(r.ok, true);
  assert.equal(r.hasil.length, 1000);
  assert.ok(lama < 100, `lama = ${lama} ms`);
});