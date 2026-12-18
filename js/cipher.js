// cipher.js
// Enkripsi dan dekripsi Hill Cipher 2x2 modulo 28.
// Alfabet: A–Z (0..25), spasi sebagai '%' (26), padding sebagai '#' (27).
// Fungsi murni, tidak menyentuh DOM. Hasil dikembalikan sebagai data:
//   sukses: { ok: true, hasil, catatan, langkah, ... }
//   gagal : { ok: false, pesan }

import {
  mod,
  kaliMatriksVektor,
  validasiKunci,
  inversMatriks2x2,
} from './matrix.js';

export const UKURAN_BLOK = 2;
export const SIMBOL_SPASI = '%';
export const SIMBOL_PADDING = '#';
export const ALFABET = `ABCDEFGHIJKLMNOPQRSTUVWXYZ${SIMBOL_SPASI}${SIMBOL_PADDING}`;

/** Pemetaan karakter alfabet ke angka: A=0, ..., Z=25, %=26, #=27. */
export function hurufKeAngka(karakter) {
  return ALFABET.indexOf(karakter);
}

/** Pemetaan angka ke karakter alfabet: 0=A, ..., 25=Z, 26=%, 27=#. */
export function angkaKeHuruf(angka) {
  return ALFABET[angka];
}

/**
 * normalisasi(teks, { padding, mode }): menyiapkan teks sebelum diproses.
 *
 * Mode:
 *  - 'plaintext' (bawaan): pertahankan A–Z, a–z, spasi, dan '%'. Spasi diubah
 *    menjadi '%'. Karakter '#' ikut dibuang agar tidak tertukar dengan padding.
 *    Jika `padding` true dan jumlah karakter ganjil, tambahkan '#' di akhir.
 *  - 'ciphertext': pertahankan A–Z, a–z, '%', dan '#' (spasi/karakter lain
 *    dibuang). Tidak pernah diberi padding.
 *  - 'blok': seperti 'plaintext' tetapi juga mengizinkan '#' (dipakai untuk
 *    input blok 2 karakter pada known-plaintext attack).
 *
 * Pembuangan dilakukan SEBELUM kapitalisasi agar huruf seperti 'ß' (yang bisa
 * berubah menjadi 'SS') tidak ikut lolos.
 */
export function normalisasi(teks, { padding = true, mode = 'plaintext' } = {}) {
  if (typeof teks !== 'string') {
    return { ok: false, pesan: 'Pesan harus berupa teks.' };
  }

  let bersih;
  if (mode === 'ciphertext') {
    bersih = teks.replace(/[^A-Za-z%#]/g, '').toUpperCase();
  } else if (mode === 'blok') {
    bersih = teks
      .replace(/[^A-Za-z %#]/g, '')
      .toUpperCase()
      .replace(/ /g, SIMBOL_SPASI);
  } else {
    bersih = teks
      .replace(/[^A-Za-z %]/g, '')
      .toUpperCase()
      .replace(/ /g, SIMBOL_SPASI);
  }

  if (bersih.length === 0) {
    const pesan =
      mode === 'ciphertext'
        ? 'Masukkan minimal satu karakter ciphertext (A–Z, %, atau #).'
        : 'Masukkan minimal satu huruf A–Z atau spasi.';
    return { ok: false, pesan };
  }

  const adaDibuang = bersih.length !== teks.length;
  let dipadding = false;
  if (mode === 'plaintext' && padding && bersih.length % UKURAN_BLOK !== 0) {
    bersih += SIMBOL_PADDING;
    dipadding = true;
  }
  return { ok: true, teks: bersih, dipadding, adaDibuang };
}

/**
 * transform(teks, matriks): fungsi bersama untuk enkripsi dan dekripsi.
 * Setiap blok 2 karakter diubah menjadi vektor p, lalu dihitung
 *
 *   c = M · p  (mod 28)
 *
 * Enkripsi memakai M = K, dekripsi memakai M = K^-1.
 * `teks` harus sudah dinormalisasi (karakter dalam ALFABET) dan berpanjang genap.
 */
export function transform(teks, matriks) {
  if (teks.length % UKURAN_BLOK !== 0) {
    return {
      ok: false,
      pesan: `Jumlah karakter harus kelipatan ${UKURAN_BLOK}, ditemukan ${teks.length}.`,
    };
  }
  const langkah = [];
  let hasil = '';
  for (let i = 0; i < teks.length; i += UKURAN_BLOK) {
    const blok = teks.slice(i, i + UKURAN_BLOK);
    const vektor = [...blok].map(hurufKeAngka);
    const mentah = kaliMatriksVektor(matriks, vektor);
    const hasilMod = mentah.map((x) => mod(x));
    const keluaran = hasilMod.map(angkaKeHuruf).join('');
    langkah.push({ blok, vektor, mentah, mod: hasilMod, keluaran });
    hasil += keluaran;
  }
  return { ok: true, hasil, langkah };
}

/**
 * enkripsi(teks, kunci): C = K · P (mod 28) untuk setiap blok 2 karakter.
 * Spasi dikodekan menjadi '%' dan padding '#' ditambahkan bila panjang ganjil.
 */
export function enkripsi(teks, kunci) {
  const v = validasiKunci(kunci);
  if (!v.ok) return v;
  const n = normalisasi(teks, { padding: true, mode: 'plaintext' });
  if (!n.ok) return n;

  const t = transform(n.teks, v.kunci);
  if (!t.ok) return t;

  const catatan = [...v.catatan];
  if (n.adaDibuang) {
    catatan.push('Karakter selain huruf A–Z dan spasi dibuang dari pesan.');
  }
  if (n.dipadding) {
    catatan.push(
      `Padding ${SIMBOL_PADDING} ditambahkan di akhir karena jumlah karakter ganjil.`
    );
  }
  return {
    ok: true,
    hasil: t.hasil,
    catatan,
    langkah: t.langkah,
    teksNormal: n.teks,
    kunci: v.kunci,
  };
}

/**
 * dekripsi(teks, kunci): P = K^-1 · C (mod 28) untuk setiap blok 2 karakter.
 *
 * Ciphertext tidak diberi padding otomatis. Setelah didekripsi, padding '#'
 * di akhir (jika ada) dihapus otomatis dan '%' dikembalikan menjadi spasi.
 */
export function dekripsi(teks, kunci) {
  const v = validasiKunci(kunci);
  if (!v.ok) return v;
  const inv = inversMatriks2x2(v.kunci);
  if (!inv.ok) return inv;
  const n = normalisasi(teks, { padding: false, mode: 'ciphertext' });
  if (!n.ok) return n;
  if (n.teks.length % UKURAN_BLOK !== 0) {
    return {
      ok: false,
      pesan:
        `Ciphertext harus berjumlah karakter genap, ditemukan ${n.teks.length} karakter. ` +
        'Periksa apakah ada karakter yang terpotong atau salah ketik.',
    };
  }

  const t = transform(n.teks, inv.invers);
  if (!t.ok) return t;

  let hasilBersih = t.hasil;
  let paddingDihapus = false;
  if (hasilBersih.endsWith(SIMBOL_PADDING)) {
    hasilBersih = hasilBersih.slice(0, -1);
    paddingDihapus = true;
  }
  const hasil = hasilBersih.replaceAll(SIMBOL_SPASI, ' ');

  const catatan = [...v.catatan];
  if (n.adaDibuang) {
    catatan.push('Karakter selain A–Z, %, dan # dibuang dari ciphertext.');
  }
  if (paddingDihapus) {
    catatan.push(`Padding ${SIMBOL_PADDING} di akhir dihapus otomatis.`);
  }
  return {
    ok: true,
    hasil,
    hasilMentah: t.hasil,
    paddingDihapus,
    catatan,
    langkah: t.langkah,
    teksNormal: n.teks,
    kunci: v.kunci,
    kunciInvers: inv.invers,
  };
}