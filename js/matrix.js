// matrix.js
// Operasi aljabar linier inti untuk Hill Cipher 2x2 modulo 28.
// Semua fungsi murni (tanpa efek samping) dan TIDAK menyentuh DOM.
// Tidak memakai library aljabar apa pun: semuanya ditulis manual.

export const MODULUS = 28;

/**
 * mod(x, m): sisa bagi yang selalu berada di rentang [0, m-1].
 * Operator % di JavaScript bisa menghasilkan nilai negatif (mis. -3 % 28 = -3),
 * sehingga hasilnya digeser: ((x % m) + m) % m.
 */
export function mod(x, m = MODULUS) {
  return ((x % m) + m) % m;
}

/**
 * gcd(a, b): faktor persekutuan terbesar (algoritma Euclid).
 * gcd(0, n) = n.
 */
export function gcd(a, b) {
  a = Math.abs(a);
  b = Math.abs(b);
  while (b !== 0) {
    [a, b] = [b, a % b];
  }
  return a;
}

/**
 * modInverse(a, m): invers perkalian a^-1 mod m, yaitu bilangan x dengan
 * a * x ≡ 1 (mod m). Dihitung dengan algoritma Euclid yang diperluas
 * (extended Euclid), yang mencari s dan t sehingga a*s + m*t = gcd(a, m).
 * Jika gcd(a, m) = 1 maka a*s ≡ 1 (mod m), jadi s adalah inversnya.
 * Jika gcd(a, m) ≠ 1, invers tidak ada dan fungsi mengembalikan null.
 */
export function modInverse(a, m = MODULUS) {
  let [rLama, r] = [mod(a, m), m];
  let [sLama, s] = [1, 0];
  while (r !== 0) {
    const q = Math.floor(rLama / r);
    [rLama, r] = [r, rLama - q * r];
    [sLama, s] = [s, sLama - q * s];
  }
  if (rLama !== 1) return null; // gcd(a, m) ≠ 1
  return mod(sLama, m);
}

/**
 * determinan(K): det([[a, b], [c, d]]) = a*d - b*c, lalu di-mod 28.
 */
export function determinan(K) {
  const [[a, b], [c, d]] = K;
  return mod(a * d - b * c);
}

/**
 * adjugate(K): untuk matriks 2x2 [[a, b], [c, d]],
 * adj(K) = [[d, -b], [-c, a]] (transpos dari matriks kofaktor).
 * Elemen di-mod 28 agar tidak negatif.
 */
export function adjugate(K) {
  const [[a, b], [c, d]] = K;
  return [
    [mod(d), mod(-b)],
    [mod(-c), mod(a)],
  ];
}

/**
 * kaliMatriksVektor(K, v): hasil kali K · v (tanpa mod).
 * Entri ke-i = jumlah_j K[i][j] * v[j]. Perkalian dan penjumlahan dilakukan
 * dalam bilangan bulat biasa; mod 28 diterapkan oleh pemanggil.
 */
export function kaliMatriksVektor(K, v) {
  return K.map((baris) => baris.reduce((jumlah, e, j) => jumlah + e * v[j], 0));
}

/**
 * kaliMatriks(A, B): hasil kali A · B (tanpa mod).
 * Entri (i, j) = jumlah_k A[i][k] * B[k][j].
 */
export function kaliMatriks(A, B) {
  return A.map((baris) =>
    B[0].map((_, j) => baris.reduce((jumlah, e, k) => jumlah + e * B[k][j], 0))
  );
}

/** modMatriks(M): menerapkan mod 28 pada setiap elemen. */
export function modMatriks(M) {
  return M.map((baris) => baris.map((e) => mod(e)));
}

/**
 * inversMatriks2x2(K): invers matriks 2x2 modulo 28.
 *
 *   K^-1 = det(K)^-1 · adj(K)   (semua elemen mod 28)
 *
 * det(K)^-1 adalah invers modular dari determinan. Jika determinan tidak
 * punya invers mod 28, matriks tidak bisa dibalik dan hasilnya { ok: false }.
 */
export function inversMatriks2x2(K) {
  const det = determinan(K);
  const detInvers = modInverse(det);
  if (detInvers === null) {
    return {
      ok: false,
      pesan: `Matriks tidak punya invers mod ${MODULUS}: det = ${det} dan gcd(${det}, ${MODULUS}) = ${gcd(det, MODULUS)}.`,
    };
  }
  const adj = adjugate(K);
  const invers = modMatriks(adj.map((baris) => baris.map((e) => e * detInvers)));
  return { ok: true, invers, det, detInvers, adjugate: adj };
}

/**
 * validasiKunci(K): memeriksa matriks kunci 2x2.
 *
 * Aturan:
 *  - Harus berbentuk 2x2 dan semua elemen bilangan bulat.
 *  - Elemen boleh di luar 0..27 (termasuk negatif); nilainya direduksi mod 28,
 *    dan hasil reduksi dicatat di `catatan`.
 *  - Kunci valid jika gcd(det, 28) = 1.
 *
 * Mengapa gcd(det, 28) harus 1: invers det mod 28 hanya ada jika det dan 28
 * tidak punya faktor persekutuan. 28 = 2² · 7, sehingga det yang genap atau
 * kelipatan 7 tidak punya invers. Tanpa invers det, K^-1 tidak ada dan
 * pesan tidak bisa didekripsi (transformasi tidak satu-satu: dua pesan berbeda
 * bisa menghasilkan ciphertext yang sama).
 */
export function validasiKunci(K) {
  const bentukBenar =
    Array.isArray(K) &&
    K.length === 2 &&
    K.every((baris) => Array.isArray(baris) && baris.length === 2);
  if (!bentukBenar) {
    return { ok: false, pesan: 'Kunci harus berupa matriks 2×2.' };
  }
  if (!K.every((baris) => baris.every((e) => Number.isInteger(e)))) {
    return { ok: false, pesan: 'Isi semua elemen dengan bilangan bulat.' };
  }

  const kunci = modMatriks(K);
  const catatan = [];
  if (K.some((baris, i) => baris.some((e, j) => e !== kunci[i][j]))) {
    catatan.push(
      `Elemen kunci direduksi mod ${MODULUS} menjadi [[${kunci[0]}], [${kunci[1]}]].`
    );
  }

  const det = determinan(kunci);
  const g = gcd(det, MODULUS);
  if (g !== 1) {
    const alasan = [];
    if (det % 2 === 0) alasan.push('genap');
    if (det % 7 === 0) alasan.push('kelipatan 7');
    return {
      ok: false,
      det,
      gcd: g,
      pesan:
        `Kunci ditolak: det = ${det}, gcd(${det}, ${MODULUS}) = ${g}. ` +
        `Determinan ${alasan.join(' dan ')} sehingga tidak punya invers mod ${MODULUS}. ` +
        'Ubah salah satu elemen agar determinan ganjil dan bukan kelipatan 7.',
    };
  }
  return { ok: true, kunci, det, gcd: g, catatan };
}