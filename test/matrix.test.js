import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  mod,
  gcd,
  modInverse,
  determinan,
  adjugate,
  kaliMatriksVektor,
  kaliMatriks,
  inversMatriks2x2,
  validasiKunci,
} from '../js/matrix.js';

test('mod: nilai negatif dan positif selalu di rentang 0..27', () => {
  assert.equal(mod(-1), 27);
  assert.equal(mod(-28), 0);
  assert.equal(mod(-29), 27);
  assert.equal(mod(0), 0);
  assert.equal(mod(28), 0);
  assert.equal(mod(54), 26);
});

test('gcd', () => {
  assert.equal(gcd(9, 28), 1);
  assert.equal(gcd(2, 28), 2);
  assert.equal(gcd(7, 28), 7);
  assert.equal(gcd(0, 28), 28);
  assert.equal(gcd(-4, 28), 4);
});

test('modInverse: nilai yang diketahui (mod 28)', () => {
  assert.equal(modInverse(3), 19);  // 3*19 = 57 ≡ 1
  assert.equal(modInverse(19), 3);  // 19*3 = 57 ≡ 1
  assert.equal(modInverse(9), 25);  // 9*25 = 225 ≡ 1
  assert.equal(modInverse(1), 1);
  assert.equal(modInverse(27), 27); // (-1)*(-1) = 1
});

test('modInverse: null jika gcd(a, 28) ≠ 1', () => {
  assert.equal(modInverse(2), null);
  assert.equal(modInverse(7), null);
  assert.equal(modInverse(14), null);
  assert.equal(modInverse(0), null);
  assert.equal(modInverse(28), null);
});

test('modInverse: a * a^-1 ≡ 1 untuk semua a yang punya invers', () => {
  let jumlah = 0;
  for (let a = 0; a < 28; a++) {
    const inv = modInverse(a);
    if (gcd(a, 28) === 1) {
      jumlah++;
      assert.equal(mod(a * inv), 1, `a = ${a}`);
    } else {
      assert.equal(inv, null, `a = ${a}`);
    }
  }
  assert.equal(jumlah, 12); // φ(28) = 12
});

test('determinan dan adjugate: K = [[3,3],[2,5]]', () => {
  const K = [[3, 3], [2, 5]];
  assert.equal(determinan(K), 9);
  assert.deepEqual(adjugate(K), [[5, 25], [26, 3]]); // [[5,-3],[-2,3]] mod 28
});

test('determinan: hasil negatif dinormalkan ke 0..27', () => {
  assert.equal(determinan([[1, 2], [3, 4]]), mod(-2)); // 26
});

test('kaliMatriksVektor dan kaliMatriks: bilangan bulat tanpa mod', () => {
  assert.deepEqual(kaliMatriksVektor([[3, 3], [2, 5]], [7, 8]), [45, 54]);
  assert.deepEqual(kaliMatriks([[1, 2], [3, 4]], [[5, 6], [7, 8]]), [[19, 22], [43, 50]]);
});

test('inversMatriks2x2: K = [[3,3],[2,5]] punya invers [[13,9],[6,19]]', () => {
  const r = inversMatriks2x2([[3, 3], [2, 5]]);
  assert.equal(r.ok, true);
  assert.equal(r.det, 9);
  assert.equal(r.detInvers, 25);
  assert.deepEqual(r.invers, [[13, 9], [6, 19]]);
});

test('inversMatriks2x2: gagal jika determinan tidak punya invers', () => {
  assert.equal(inversMatriks2x2([[2, 4], [1, 2]]).ok, false); // det = 0
  assert.equal(inversMatriks2x2([[1, 0], [0, 2]]).ok, false); // det genap
  assert.equal(inversMatriks2x2([[1, 0], [0, 7]]).ok, false); // det kelipatan 7
});

test('validasiKunci: kunci valid', () => {
  const r = validasiKunci([[3, 3], [2, 5]]);
  assert.equal(r.ok, true);
  assert.equal(r.det, 9);
  assert.equal(r.gcd, 1);
  assert.deepEqual(r.catatan, []);
});

test('validasiKunci: det genap ditolak dengan alasan', () => {
  const r = validasiKunci([[1, 0], [0, 2]]); // det = 2
  assert.equal(r.ok, false);
  assert.equal(r.det, 2);
  assert.equal(r.gcd, 2);
  assert.match(r.pesan, /det = 2/);
  assert.match(r.pesan, /genap/);
});

test('validasiKunci: det kelipatan 7 ditolak dengan alasan', () => {
  const r = validasiKunci([[1, 0], [0, 7]]); // det = 7
  assert.equal(r.ok, false);
  assert.equal(r.gcd, 7);
  assert.match(r.pesan, /kelipatan 7/);
});

test('validasiKunci: det = 0 ditolak (genap sekaligus kelipatan 7)', () => {
  const r = validasiKunci([[2, 4], [1, 2]]);
  assert.equal(r.ok, false);
  assert.equal(r.gcd, 28);
  assert.match(r.pesan, /genap dan kelipatan 7/);
});

test('validasiKunci: elemen negatif atau > 27 direduksi mod 28 dan dicatat', () => {
  const r = validasiKunci([[-25, 31], [2, 5]]); // setara [[3,3],[2,5]]
  assert.equal(r.ok, true);
  assert.deepEqual(r.kunci, [[3, 3], [2, 5]]);
  assert.equal(r.catatan.length, 1);
});

test('validasiKunci: bentuk dan tipe tidak valid ditolak', () => {
  assert.equal(validasiKunci([[1, 2, 3], [4, 5, 6]]).ok, false);
  assert.equal(validasiKunci([[1, 2]]).ok, false);
  assert.equal(validasiKunci(null).ok, false);
  assert.match(validasiKunci([[1.5, 2], [3, 5]]).pesan, /bilangan bulat/);
  assert.match(validasiKunci([['3', 3], [2, 5]]).pesan, /bilangan bulat/);
  assert.match(validasiKunci([[NaN, 3], [2, 5]]).pesan, /bilangan bulat/);
});

test('seluruh 28^4 matriks: jumlah kunci valid = 193.536 dan K·K^-1 = I', () => {
  // |GL2(Z28)| = |GL2(Z4)| · |GL2(Z7)|
  // GL2(Z4) = 6 · 2^4 = 96, GL2(Z7) = (49-1)(49-7) = 48 · 42 = 2016
  // => 96 · 2016 = 193.536
  let valid = 0;
  for (let a = 0; a < 28; a++)
    for (let b = 0; b < 28; b++)
      for (let c = 0; c < 28; c++)
        for (let d = 0; d < 28; d++) {
          const K = [[a, b], [c, d]];
          const v = validasiKunci(K);
          const inv = inversMatriks2x2(K);
          assert.equal(v.ok, inv.ok);
          if (v.ok) {
            valid++;
            const hasil = kaliMatriks(K, inv.invers).map((br) => br.map((e) => mod(e)));
            assert.deepEqual(hasil, [[1, 0], [0, 1]]);
          }
        }
  assert.equal(valid, 193536);
});