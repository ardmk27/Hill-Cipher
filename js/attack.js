// attack.js
// Serangan known-plaintext terhadap Hill Cipher 2x2 modulo 28.
// Fungsi murni, tidak menyentuh DOM.
//
// Ide: cipher ini linier, yaitu c = K · p (mod 28). Jika penyerang punya dua
// pasang (p1, c1) dan (p2, c2), susun kolom-kolomnya menjadi matriks:
//
//   P = [p1 p2]    C = [c1 c2]    sehingga    C = K · P  (mod 28)
//
// Jika P punya invers mod 28, maka kuncinya langsung ketemu:
//
//   K = C · P^-1  (mod 28)

import {
  gcd,
  determinan,
  inversMatriks2x2,
  kaliMatriks,
  modMatriks,
  validasiKunci,
  MODULUS,
} from './matrix.js';
import { normalisasi, hurufKeAngka, transform, UKURAN_BLOK } from './cipher.js';

/** Susun dua vektor menjadi matriks 2x2 dengan vektor sebagai kolom. */
function susunKolom(v1, v2) {
  return [
    [v1[0], v2[0]],
    [v1[1], v2[1]],
  ];
}

/**
 * serangKnownPlaintext(pasangan): memulihkan kunci dari pasangan blok.
 *
 * `pasangan` adalah array berisi { plaintext, ciphertext }. Setiap teks harus
 * tepat 2 karakter (A–Z, spasi/%, atau #) setelah dibersihkan. Minimal 2 pasangan.
 *
 * Pasangan tambahan (ke-3 dan seterusnya) bersifat opsional dan dipakai untuk
 * verifikasi independen. Jika ada beberapa pasangan, fungsi mencari dua
 * pasangan yang matriks P-nya punya invers mod 28.
 */
export function serangKnownPlaintext(pasangan) {
  if (!Array.isArray(pasangan) || pasangan.length < 2) {
    return {
      ok: false,
      pesan: 'Masukkan minimal dua pasangan blok plaintext dan ciphertext.',
    };
  }

  // 1. Validasi: setiap blok harus tepat 2 karakter
  const data = [];
  for (let i = 0; i < pasangan.length; i++) {
    const nomor = i + 1;
    const p = normalisasi(pasangan[i]?.plaintext, { padding: false, mode: 'blok' });
    const c = normalisasi(pasangan[i]?.ciphertext, { padding: false, mode: 'ciphertext' });
    if (!p.ok || p.teks.length !== UKURAN_BLOK) {
      return {
        ok: false,
        pesan: `Pasangan ${nomor}: plaintext harus tepat ${UKURAN_BLOK} karakter (A–Z, spasi/%, atau #)${p.ok ? `, ditemukan ${p.teks.length} karakter` : ''}.`,
      };
    }
    if (!c.ok || c.teks.length !== UKURAN_BLOK) {
      return {
        ok: false,
        pesan: `Pasangan ${nomor}: ciphertext harus tepat ${UKURAN_BLOK} karakter (A–Z, %, atau #)${c.ok ? `, ditemukan ${c.teks.length} karakter` : ''}.`,
      };
    }
    data.push({
      plaintext: p.teks,
      ciphertext: c.teks,
      p: [...p.teks].map(hurufKeAngka),
      c: [...c.teks].map(hurufKeAngka),
    });
  }

  // 2. Cari dua pasangan dengan P yang bisa dibalik mod 28
  let dipakai = null;
  let invP = null;
  let P = null;
  let detTerakhir = null;
  outer: for (let i = 0; i < data.length; i++) {
    for (let j = i + 1; j < data.length; j++) {
      const kandidat = susunKolom(data[i].p, data[j].p);
      const inv = inversMatriks2x2(kandidat);
      if (inv.ok) {
        dipakai = [i, j];
        invP = inv;
        P = kandidat;
        break outer;
      }
      detTerakhir = determinan(kandidat);
    }
  }
  if (!dipakai) {
    return {
      ok: false,
      pesan:
        `Matriks plaintext P tidak bisa dibalik mod ${MODULUS} (det = ${detTerakhir}, ` +
        `gcd(${detTerakhir}, ${MODULUS}) = ${gcd(detTerakhir, MODULUS)}). ` +
        'Gunakan pasangan blok lain agar det(P) ganjil dan bukan kelipatan 7.',
    };
  }

  // 3. K = C · P^-1 (mod 28)
  const [i, j] = dipakai;
  const C = susunKolom(data[i].c, data[j].c);
  const K = modMatriks(kaliMatriks(C, invP.invers));

  // 4. Kunci yang ditemukan harus berupa kunci Hill yang valid
  const vk = validasiKunci(K);
  if (!vk.ok) {
    return {
      ok: false,
      pesan:
        `Kunci hasil perhitungan [[${K[0]}], [${K[1]}]] tidak valid (det = ${vk.det}, gcd = ${vk.gcd}). ` +
        'Data ini tidak mungkin dihasilkan oleh kunci Hill yang valid; periksa kembali pasangan blok.',
    };
  }

  // 5. Verifikasi: enkripsi ulang semua plaintext dengan K dan bandingkan
  const verifikasi = data.map((d) => {
    const t = transform(d.plaintext, K);
    return {
      plaintext: d.plaintext,
      diharapkan: d.ciphertext,
      hasil: t.hasil,
      cocok: t.hasil === d.ciphertext,
    };
  });
  const terverifikasi = verifikasi.every((v) => v.cocok);

  const catatan = [
    `Kunci dihitung dari pasangan ke-${i + 1} dan ke-${j + 1}.`,
  ];
  if (data.length === 2) {
    catatan.push(
      'Dengan dua pasangan saja, verifikasi pasti cocok karena K dihitung dari pasangan yang sama. ' +
        'Tambahkan pasangan ketiga untuk pengujian independen.'
    );
  }

  const langkah = [
    { judul: 'Matriks plaintext P (kolom = blok)', nilai: P },
    { judul: 'Matriks ciphertext C (kolom = blok)', nilai: C },
    { judul: `det(P) mod ${MODULUS}`, nilai: invP.det },
    { judul: `Invers det(P) mod ${MODULUS}`, nilai: invP.detInvers },
    { judul: 'adj(P)', nilai: invP.adjugate },
    { judul: `P^-1 mod ${MODULUS}`, nilai: invP.invers },
    { judul: `K = C · P^-1 mod ${MODULUS}`, nilai: K },
  ];

  return { ok: true, kunci: K, terverifikasi, verifikasi, catatan, langkah };
}