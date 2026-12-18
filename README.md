# Hill Cipher Studio
**Deardo Cristoph Damanik - 140810250077**

[Buka Hill Cipher Studio](https://ardmk27.github.io/Hill-Cipher/)


**Aplikasi Pengacak dan Pembuka Pesan Rahasia Menggunakan Matriks**

Aplikasi web interaktif untuk enkripsi, dekripsi, dan simulasi *known-plaintext attack* menggunakan **Hill Cipher $2 \times 2$ modulo 28**. Dibangun sebagai **Project Akhir Mata Kuliah Aljabar Linier** menggunakan HTML, CSS, dan JavaScript murni dengan seluruh operasi matriks ditulis sendiri tanpa library perhitungan siap pakai (*zero-dependency*).

---

## Latar Belakang & Tujuan

Di dunia informatika, keamanan data sangat penting agar pesan yang dikirim hanya dapat dibaca oleh penerima yang berhak. **Hill Cipher** adalah algoritma kriptografi klasik yang bekerja sepenuhnya menggunakan matriks, sehingga relevan untuk memperlihatkan penerapan nyata aljabar linier.

**Tujuan Project:**
- Membuat aplikasi web yang dapat mengacak (enkripsi) dan membuka kembali (dekripsi) pesan teks menggunakan matriks.
- Menunjukkan penerapan nyata konsep aljabar linier (perkalian matriks, determinan, invers matriks, dan sistem persamaan linier) di bidang Teknik Informatika.
- Menampilkan langkah perhitungan secara transparan agar mudah dipahami oleh pengguna awam.

### Pengembangan dari Rancangan Awal (Mod 26 $\to$ Mod 28)

Pada laporan awal, sistem dirancang menggunakan alfabet standar **modulo 26** ($A=0 \dots Z=25$, contoh `"HI"` $\to$ `"TC"`). Dalam tahap implementasi, alfabet diperluas menjadi **modulo 28** dengan menambahkan `%` (indeks 26) sebagai representasi spasi dan `#` (indeks 27) sebagai padding otomatis. Perubahan ini dilakukan untuk mengatasi dua keterbatasan Hill Cipher standar—yaitu hilangnya spasi antar kata dan ambiguitas huruf padding `X` saat dekripsi—sehingga contoh `"HI"` kini menghasilkan `"R%"` dan pesan berspasi dapat kembali utuh saat didekripsi.

---

## Fitur Utama

- **Enkripsi & Dekripsi Modulo 28:** Mendukung huruf `A–Z`, spasi (dikodekan sebagai `%`), dan padding otomatis (`#`) untuk pesan berpanjang ganjil.
- **Validasi Matriks Kunci Real-Time:** Memeriksa bentuk matriks $2 \times 2$, tipe bilangan bulat, reduksi otomatis elemen di luar rentang `0..27`, nilai determinan, dan syarat invertibilitas $\gcd(\det(K), 28) = 1$.
- **Langkah Perhitungan Transparan:** Menampilkan tabel rinci untuk setiap blok 2 karakter—mulai dari konversi vektor angka, perkalian matriks, hasil mentah, reduksi modulo 28, hingga karakter hasil.
- **Simulasi *Known-Plaintext Attack*:** Memulihkan matriks kunci $K$ dari 2 hingga 5 pasangan blok plaintext–ciphertext menggunakan $K = C \cdot P^{-1} \pmod{28}$, lengkap dengan pencarian otomatis pasangan $P$ yang invertibel, rincian perhitungan, serta tabel verifikasi independen.
- **Pengujian Otomatis Menyeluruh:** Dilengkapi *unit test* bawaan Node.js (`node:test`) termasuk verifikasi menyeluruh terhadap seluruh $28^4 = 614.656$ matriks.

---

## Skema Pemetaan Alfabet (Mod 28)

| Indeks | Karakter | Peran |
| :---: | :---: | :--- |
| `0 – 25` | `A – Z` | Huruf kapital alfabet Latin |
| `26` | `%` | Representasi spasi |
| `27` | `#` | Simbol padding otomatis (khusus pesan berpanjang ganjil) |

**Aturan normalisasi:**
- **Saat enkripsi:** Huruf diubah ke kapital, spasi dikonversi menjadi `%`, dan karakter di luar `A–Z` serta spasi (termasuk `#`) dibuang. Jika panjang karakter ganjil, `#` ditambahkan di akhir.
- **Saat dekripsi:** Karakter `A–Z`, `%`, dan `#` dipertahankan (panjang ciphertext wajib genap). Setelah didekripsi, `#` di akhir pesan otomatis dihapus dan `%` dikembalikan menjadi spasi asli.

---

## Konsep Aljabar Linier & Pemetaan Kode

| Konsep Aljabar Linier | Rumus / Prinsip | Implementasi di Kode |
| :--- | :--- | :--- |
| **Aritmatika Modular & FPB** | $x \bmod 28 \in [0, 27]$ dan Algoritma Euclid | `mod()`, `gcd()` di `js/matrix.js` |
| **Determinan & Syarat Invertibilitas** | $\det(K) = ad - bc \pmod{28}$, valid jika $\gcd(\det(K), 28) = 1$ (ganjil & bukan kelipatan 7) | `determinan()`, `validasiKunci()` di `js/matrix.js` |
| **Invers Modular (*Extended Euclid*)** | Mencari $d^{-1}$ sehingga $d \cdot d^{-1} \equiv 1 \pmod{28}$ | `modInverse()` di `js/matrix.js` |
| **Matriks Adjugate & Invers $2\times2$** | $K^{-1} = \det(K)^{-1} \cdot \text{adj}(K) \pmod{28}$ | `adjugate()`, `inversMatriks2x2()` di `js/matrix.js` |
| **Transformasi Linier (Enkripsi & Dekripsi)** | $\mathbf{c} = K \cdot \mathbf{p} \pmod{28}$ dan $\mathbf{p} = K^{-1} \cdot \mathbf{c} \pmod{28}$ | `kaliMatriksVektor()` di `js/matrix.js`; `transform()`, `enkripsi()`, `dekripsi()` di `js/cipher.js` |
| **Sistem Persamaan Linier (SPL) & Persamaan Matriks** | 2 pasang blok membentuk 4 persamaan linier (4 elemen kunci $a,b,c,d$) yang diselesaikan lewat $C = K \cdot P \implies K = C \cdot P^{-1} \pmod{28}$ | `kaliMatriks()` di `js/matrix.js`; `serangKnownPlaintext()` di `js/attack.js` |

Karena $28 = 2^2 \times 7$, determinan yang genap atau kelipatan 7 tidak memiliki invers modulo 28. Jika kunci tidak invertibel, transformasi tidak bersifat satu-satu (injektif) sehingga pesan tidak dapat didekripsi secara unik. Dari total $28^4 = 614.656$ matriks $2 \times 2$, terdapat tepat **193.536** matriks kunci yang valid.

---

## Arsitektur & Struktur Proyek

Proyek ini memisahkan logika matematika murni dari antarmuka pengguna (DOM), sehingga seluruh modul inti dapat diuji langsung di Node.js tanpa browser.

```text
hill-cipher-studio/
├── index.html              # Struktur halaman web dan formulir antarmuka
├── package.json            # Konfigurasi ES Modules dan skrip pengujian
├── README.md               # Dokumentasi proyek
├── css/
│   └── style.css           # Styling antarmuka responsif tema gelap
├── js/
│   ├── matrix.js           # Operasi aljabar linier mod 28 (pure functions)
│   ├── cipher.js           # Normalisasi, enkripsi, dan dekripsi blok 2x2
│   ├── attack.js           # Algoritma serangan known-plaintext (K = C · P^-1)
│   └── app.js              # Satu-satunya file pengelola DOM dan interaksi UI
└── test/
    ├── matrix.test.js      # Pengujian operasi matriks & seluruh 28^4 matriks
    ├── cipher.test.js      # Pengujian normalisasi, round-trip, & kinerja
    └── attack.test.js      # Pengujian pemulihan kunci & kasus tepi serangan
```

---

## Contoh Pengujian Manual

Untuk mencoba seluruh fitur secara cepat di aplikasi:

- **Matriks Kunci $K$:**
  ```text
  [ 3  3 ]
  [ 2  5 ]
  ```
  Status: **Valid** ($\det = 9$, $\gcd(9, 28) = 1$, $K^{-1} = \begin{bmatrix} 13 & 9 \\ 6 & 19 \end{bmatrix}$).
- **Uji Enkripsi:**
  - Plaintext: `HI YA`
  - Normalisasi internal: `HI%YA#`
  - Ciphertext hasil: `R%KEZX`
- **Uji Dekripsi:**
  - Ciphertext: `R%KEZX`
  - Hasil dekripsi: `HI YA` (padding `#` otomatis dihapus dan `%` kembali menjadi spasi)
- **Uji Simulasi *Known-Plaintext Attack*:**
  - Pasangan 1: `HI` $\to$ `R%`
  - Pasangan 2: `TH` $\to$ `WR`
  - Pasangan 3 *(opsional, verifikasi independen)*: `%Y` $\to$ `KE`
  - Kunci ditemukan: `[[3, 3], [2, 5]]` (**Terverifikasi**)

---
