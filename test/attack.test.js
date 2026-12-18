import { test } from 'node:test';
import assert from 'node:assert/strict';
import { serangKnownPlaintext } from '../js/attack.js';
import { enkripsi } from '../js/cipher.js';
import { validasiKunci } from '../js/matrix.js';

const K = [[3, 3], [2, 5]];

function pasang(plaintext, kunci) {
  return { plaintext, ciphertext: enkripsi(plaintext, kunci).hasil };
}

test('menemukan kunci asli dari dua pasangan ("HI" dan "TH")', () => {
  const r = serangKnownPlaintext([pasang('HI', K), pasang('TH', K)]);
  assert.equal(r.ok, true);
  assert.deepEqual(r.kunci, K);
  assert.equal(r.terverifikasi, true);
  assert.ok(r.langkah.length > 0);
});

test('menemukan kunci dengan blok plaintext yang mengandung spasi', () => {
  // "H " -> (7, 26) dan "TH" -> (19, 7) => det(P) = 49 - 494 = -445 ≡ 3 (mod 28), gcd(3, 28) = 1
  const r = serangKnownPlaintext([pasang('H ', K), pasang('TH', K)]);
  assert.equal(r.ok, true);
  assert.deepEqual(r.kunci, K);
  assert.equal(r.terverifikasi, true);
});

test('dua pasangan: ada catatan bahwa verifikasi belum independen', () => {
  const r = serangKnownPlaintext([pasang('HI', K), pasang('TH', K)]);
  assert.ok(r.catatan.some((c) => /pasangan ketiga/.test(c)));
});

test('tiga pasangan benar: terverifikasi secara independen', () => {
  const r = serangKnownPlaintext([pasang('HI', K), pasang('TH', K), pasang('ER', K)]);
  assert.equal(r.ok, true);
  assert.equal(r.terverifikasi, true);
  assert.equal(r.verifikasi.length, 3);
  assert.ok(!r.catatan.some((c) => /pasangan ketiga/.test(c)));
});

test('pasangan ketiga yang salah membuat verifikasi gagal', () => {
  const r = serangKnownPlaintext([
    pasang('HI', K),
    pasang('TH', K),
    { plaintext: 'ER', ciphertext: 'AA' },
  ]);
  assert.equal(r.ok, true);
  assert.equal(r.terverifikasi, false);
  assert.equal(r.verifikasi[2].cocok, false);
});

test('huruf kecil dan tanda baca tidak valid pada input dibersihkan', () => {
  const r = serangKnownPlaintext([
    { plaintext: 'h!i', ciphertext: 'r %' },
    pasang('TH', K),
  ]);
  assert.equal(r.ok, true);
  assert.deepEqual(r.kunci, K);
});

test('P tidak bisa dibalik: ditolak dan meminta pasangan lain', () => {
  // "AB" = (0,1) dan "AB" lagi => kolom identik => det(P) = 0
  const r = serangKnownPlaintext([pasang('AB', K), pasang('AB', K)]);
  assert.equal(r.ok, false);
  assert.match(r.pesan, /tidak bisa dibalik/);
  assert.match(r.pesan, /pasangan blok lain/);
});

test('beberapa pasangan: mencari dua pasangan dengan P yang bisa dibalik', () => {
  // pasangan 1 dan 2 identik (P tidak invertibel), pasangan 3 membantu: det([[0,19],[1,7]]) = 9
  const r = serangKnownPlaintext([pasang('AB', K), pasang('AB', K), pasang('TH', K)]);
  assert.equal(r.ok, true);
  assert.deepEqual(r.kunci, K);
  assert.equal(r.terverifikasi, true);
  assert.match(r.catatan[0], /pasangan ke-1 dan ke-3/);
});

test('pasangan "AB" dan "CD" ditolak: det(P) = -2 ≡ 26 (genap)', () => {
  const r = serangKnownPlaintext([pasang('AB', K), pasang('CD', K)]);
  assert.equal(r.ok, false);
  assert.match(r.pesan, /det = 26/);
});

test('pasangan "AB" dan "HI" ditolak: det(P) = -7 ≡ 21 (kelipatan 7)', () => {
  const r = serangKnownPlaintext([pasang('AB', K), pasang('HI', K)]);
  assert.equal(r.ok, false);
  assert.match(r.pesan, /det = 21/);
});

test('panjang blok harus tepat 2 karakter', () => {
  const salah1 = serangKnownPlaintext([{ plaintext: 'HIT', ciphertext: 'R%A' }, pasang('TH', K)]);
  assert.equal(salah1.ok, false);
  assert.match(salah1.pesan, /Pasangan 1/);
  assert.match(salah1.pesan, /tepat 2 karakter/);

  const salah2 = serangKnownPlaintext([pasang('HI', K), { plaintext: 'TH', ciphertext: 'X' }]);
  assert.equal(salah2.ok, false);
  assert.match(salah2.pesan, /Pasangan 2/);
  assert.match(salah2.pesan, /ciphertext/);
});

test('input kosong atau kurang dari dua pasangan ditolak', () => {
  assert.equal(serangKnownPlaintext([]).ok, false);
  assert.equal(serangKnownPlaintext([pasang('HI', K)]).ok, false);
  assert.equal(serangKnownPlaintext(null).ok, false);
  assert.equal(serangKnownPlaintext([{ plaintext: '', ciphertext: '' }, pasang('HI', K)]).ok, false);
});

test('data yang tidak mungkin berasal dari kunci Hill valid ditolak', () => {
  // ciphertext semuanya sama untuk plaintext berbeda => K tidak bisa dibalik
  const r = serangKnownPlaintext([
    { plaintext: 'HI', ciphertext: 'AA' },
    { plaintext: 'TH', ciphertext: 'AA' },
  ]);
  assert.equal(r.ok, false);
  assert.match(r.pesan, /tidak valid/);
});

test('kunci yang ditemukan pada seluruh kunci valid sampel sama dengan kunci asli', () => {
  const blok = ['HI', 'TH', 'ER', 'H ', 'QZ'];
  let diuji = 0;
  for (let a = 0; a < 28; a += 3)
    for (let b = 0; b < 28; b += 5)
      for (let c = 0; c < 28; c += 4)
        for (let d = 0; d < 28; d += 3) {
          const kunci = [[a, b], [c, d]];
          if (!validasiKunci(kunci).ok) continue;
          const r = serangKnownPlaintext(blok.map((p) => pasang(p, kunci)));
          if (!r.ok) continue;
          assert.deepEqual(r.kunci, kunci);
          assert.equal(r.terverifikasi, true);
          diuji++;
        }
  assert.ok(diuji > 100, `hanya ${diuji} kunci yang diuji`);
});