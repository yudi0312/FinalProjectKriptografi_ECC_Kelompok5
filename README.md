# Simulasi Penghitungan Suara Terenkripsi dengan EC ElGamal dan Verifikasi Surat Suara Menggunakan ECDSA

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white">
  <img alt="PyCryptodome" src="https://img.shields.io/badge/PyCryptodome-555555?style=for-the-badge">
  <img alt="Kurva P-256" src="https://img.shields.io/badge/Kurva-P--256-16803C?style=for-the-badge">
</p>

<p align="center"><strong>Penghitungan Suara Terenkripsi dengan EC ElGamal dan ECDSA di Python</strong></p>
<p align="center"><em>Tugas Mata Kuliah Kriptografi · Semester 5</em></p>

## Anggota Kelompok 5

| No. | Nama                                    | NRP            |
| --- | --------------------------------------- | -------------- |
| 1   | **Putu Yudi Nandanjaya Wiraguna** | `5027241080` |
| 2   | **Raihan Fahri Ghazali**          | `5027241061` |
| 3   | **I Gede Bagus Saka Sinatrya**    | `5027241088` |

## Abstrak

Penghitungan suara pada pemilihan ketua kelas biasanya dilakukan dengan membaca setiap pilihan. Proyek ini mensimulasikan cara menghitung total suara dari surat suara yang masih terenkripsi. Pilihan dienkripsi menggunakan **Elliptic Curve ElGamal**. Setiap surat suara diberi tanda tangan **Elliptic Curve Digital Signature Algorithm** (ECDSA) agar kotak suara dapat memeriksa pengirim dan integritas paket sebelum menerimanya. Kedua skema menggunakan kurva P-256 dengan pasangan kunci terpisah. Dalam skenario lima pemilih dan dua kandidat, program menolak paket yang telah diubah dan pengiriman ulang, lalu menghasilkan tiga suara untuk Kandidat A dan dua suara untuk Kandidat B. Hasil penghitungan juga cocok dengan hitungan langsung pada seluruh 32 urutan pilihan yang mungkin.


## 1. Latar belakang

Pada penghitungan biasa, pihak yang menghitung membaca isi surat suara satu per satu. Sifat aditif EC ElGamal memungkinkan pilihan dijumlahkan dalam bentuk terenkripsi dan hanya agregatnya yang dibuka pada tahap penghitungan. Kotak suara juga perlu memeriksa kelayakan paket sebelum memasukkannya ke agregat. Dalam proyek ini, ECDSA memeriksa apakah paket ditandatangani dengan kunci pemilih terdaftar dan apakah isinya berubah setelah ditandatangani.

Tujuan proyek adalah menjelaskan operasi titik kurva eliptik yang memungkinkan penghitungan, menerapkan verifikasi surat suara dan pengecekan suara ganda, serta menguji hasil agregat terhadap hitungan langsung. Prototipe berjalan di satu terminal, menggunakan lima pemilih fiktif dan dua kandidat, serta menyimpan data dalam memori selama sesi.

## 2. Skema ECC

### 2.1 Kurva eliptik P-256

Pada medan prima $\mathbb{F}_p$, kurva eliptik dalam bentuk Weierstrass pendek dapat ditulis sebagai $y^2 = x^3 + ax + b \pmod p$. P-256 menetapkan parameter kurva dan titik generator $G$. Titik-titik pada kurva, bersama titik identitas $\mathcal{O}$, membentuk grup terhadap penjumlahan titik. Untuk sembarang titik $P$, berlaku $P + \mathcal{O} = P$, dan $0G = \mathcal{O}$. Perkalian skalar $kG$ menyatakan penjumlahan $G$ sebanyak $k$ kali.

*Elliptic Curve Discrete Logarithm Problem* (ECDLP) adalah masalah mencari $k$ dari pasangan $G$ dan $kG$. Pada grup P-256, menghitung $kG$ untuk $k$ yang diketahui mudah dilakukan, sementara mencari skalar rahasia dari titik publiknya sulit secara komputasi. Pemulihan total suara di proyek ini dapat dilakukan dengan membandingkan enam kemungkinan karena totalnya diketahui berada dalam rentang 0–5. [ECC Part 1](<materi/ECC%20Part%201.pdf>) · [ECC Part 2, hlm. 19–32](<materi/ECC%20Part%202.pdf>)

### 2.2 Enkripsi dan penghitungan dengan EC ElGamal

Panitia menghasilkan kunci privat $d$ dan kunci publik $Q=dG$. Pilihan Kandidat A dikodekan sebagai $m=1$ dan Kandidat B sebagai $m=0$. Untuk setiap suara, program membangkitkan skalar acak baru $r$ dan membentuk dua titik ciphertext.

$$
C_1=rG, \qquad C_2=mG+rQ
$$

Misalkan ada $n$ suara sah. Kotak suara menjumlahkan komponen pertama menjadi $R$ dan komponen kedua menjadi $S$.

$$
\begin{aligned}
R &= \sum_{i=1}^{n} C_{1,i} = \left(\sum_{i=1}^{n}r_i\right)G \\
S &= \sum_{i=1}^{n} C_{2,i} = \left(\sum_{i=1}^{n}m_i\right)G + \left(\sum_{i=1}^{n}r_i\right)Q \\
S-dR &= \left(\sum_{i=1}^{n}m_i\right)G
\end{aligned}
$$

Suku acak hilang karena $Q=dG$. Program mencocokkan titik hasil dengan $0G, G, \ldots, nG$ untuk memperoleh total Kandidat A. Total Kandidat B adalah $n$ dikurangi jumlah suara A. Ketika semua pemilih memilih B, hasil dekripsinya adalah titik identitas. Pengodean $mG$ dipilih agar penjumlahan titik mewakili penjumlahan suara. [ECC Part 2, hlm. 40–45](<materi/ECC%20Part%202.pdf>)

### 2.3 Verifikasi dengan ECDSA

Setiap pemilih memiliki pasangan kunci ECDSA P-256. Pemilih menandatangani hash SHA-256 dari data surat suara dengan kunci privatnya. Kotak suara menghitung ulang hash dan memverifikasi tanda tangan dengan kunci publik yang terdaftar untuk ID pemilih tersebut. Perubahan pada ID atau titik ciphertext ikut mengubah data yang diperiksa.

Program menggunakan mode `deterministic-rfc6979` dari PyCryptodome. Nonce ECDSA diturunkan secara deterministik dari kunci privat dan hash pesan. Skalar $r$ EC ElGamal memiliki fungsi berbeda dan dibangkitkan secara acak untuk setiap enkripsi suara. [Dokumentasi ECDSA PyCryptodome](https://www.pycryptodome.org/src/signature/dsa) · [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html)

## 3. Desain sistem dan implementasi

```text
Pemilih P01–P05
  |
  v
Validasi A/B -> Enkripsi EC ElGamal -> Tanda tangan ECDSA
  |
  v
Kotak suara: periksa sesi, daftar pemilih, tanda tangan, dan suara ganda
  |-- Paket ditolak: jumlah suara sah tetap
  |
  v
Lima ciphertext diterima -> Jumlahkan pasangan titik -> Dekripsi agregat
  |
  v
Total Kandidat A dan Kandidat B
```

Saat program dimulai, panitia membuat UUID baru untuk pemilihan dan satu pasangan kunci EC ElGamal. Program juga membuat lima pasangan kunci ECDSA dan mendaftarkan kunci publiknya untuk `P01` hingga `P05`. Kotak suara menggunakan daftar tersebut untuk verifikasi. Setelah paket diterima, kotak suara menyimpan salinan pasangan titik berdasarkan ID pemilih.

| Komponen di [voting.py](voting.py) | Tanggung jawab                                                                                                              |
| --------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `encrypt_vote`                  | Memetakan A/B ke 1/0 dan menghasilkan pasangan titik dengan skalar acak baru.                                               |
| `SignedBallot`                  | Membawa ID pemilihan, ID pemilih, ciphertext, dan tanda tangan. Metode `digest` menghitung hash data yang ditandatangani. |
| `sign_ballot`                   | Menandatangani hash dengan kunci privat ECDSA pemilih.                                                                      |
| `BallotBox.submit`              | Memeriksa ID pemilihan, pemilih terdaftar, tanda tangan, dan suara ganda dalam urutan tersebut.                             |
| `tally_votes`                   | Menjumlahkan ciphertext yang diterima, mendekripsi agregat, dan mencari total suara di rentang yang mungkin.                |

Hash SHA-256 dihitung dari susunan byte berikut.

```text
ECC-VOTE + versi 0x01 + UUID pemilihan + ID pemilih + C1 + C2
```

UUID memakai 16 byte dan ID pemilih memakai tiga byte ASCII. Setiap titik biasa dikodekan sebagai `0x04` diikuti koordinat `x` dan `y`, masing-masing 32 byte *big-endian*. Titik identitas dikodekan sebagai `0x00`. Tanda tangan disimpan bersama paket dan diverifikasi terhadap hash susunan tersebut. [Dokumentasi operasi titik ECC PyCryptodome](https://www.pycryptodome.org/src/public_key/ecc)

## 4. Analisis keamanan

Kotak suara memercayai daftar kunci publik yang dibuat saat sesi dimulai. Verifikasi ECDSA mengikat UUID pemilihan, ID pemilih, dan kedua titik ciphertext ke kunci penandatangan. Pemeriksaan sesi dan suara ganda menggunakan data kotak suara dalam proses yang sama.

| Ancaman | Kontrol dalam prototipe | Cakupan dan batasan |
| --- | --- | --- |
| Isi surat suara diubah setelah ditandatangani | ECDSA memverifikasi hash yang mencakup $C_1$ dan $C_2$. | Perubahan pada salah satu titik gagal diverifikasi dengan tanda tangan asli. |
| Surat suara dikirim atas nama pemilih lain | Kotak suara memeriksa bahwa ID terdaftar dan memverifikasi tanda tangan dengan kunci publik untuk ID tersebut. | Identitas pemilih bergantung pada pemetaan ID ke kunci publik dan kerahasiaan kunci privat pemilih. |
| Surat suara dari sesi lain dikirim ke sesi aktif | Kotak suara membandingkan UUID paket dengan UUID sesi. UUID paket juga termasuk dalam data yang ditandatangani. | Paket dengan UUID sesi lain ditolak, termasuk paket yang ditandatangani secara sah untuk sesi asalnya. |
| Surat suara sah dikirim ulang | Kotak suara memeriksa apakah ID pemilih sudah memiliki suara yang diterima. | Paket asli tetap memiliki tanda tangan sah. Pemeriksaan ID membatasi satu suara per pemilih selama sesi aktif. Data penerimaan berada di memori dan sesi baru dibuat saat program dijalankan kembali. |
| Pemilih terdaftar menandatangani ciphertext dengan nilai di luar 0 atau 1 | Jalur input lokal membatasi pilihan ke A/B. `encrypt_vote` memetakan A ke 1 dan B ke 0. | Kotak suara menerima pasangan titik bertanda tangan tanpa pembuktian kriptografis bahwa nilai yang dienkripsi adalah 0 atau 1. |
| Pilihan individual diketahui | Penghitungan menjumlahkan ciphertext lalu mendekripsi agregat. | Kotak suara mengaitkan ciphertext dengan ID pemilih. Pemegang kunci privat panitia yang memperoleh ciphertext individual dapat membukanya. Masukan interaktif juga terlihat saat diketik. Prototipe mengasumsikan panitia tepercaya. |

## 5. Panduan menjalankan dan contoh hasil

Jalankan perintah berikut dari folder proyek. Dependensi tercantum di [requirements.txt](requirements.txt).

```powershell
python -m pip install -r requirements.txt
python voting.py                  # Masukkan pilihan lima pemilih
python voting.py --demo           # Skenario otomatis dengan keluaran ringkas
python voting.py --demo --detail  # Koordinat C1/C2 dan langkah dekripsi
```

Pada mode interaktif, masukkan `A` atau `B` untuk setiap pemilih. Masukan yang salah diminta ulang untuk pemilih yang sama. Opsi `--detail` juga dapat digunakan saat input interaktif. Warna digunakan jika terminal mendukungnya. Di PowerShell, jalankan `$env:NO_COLOR = '1'` untuk memakai teks polos dan `Remove-Item Env:NO_COLOR` untuk memulihkan perilaku bawaan.

### Cuplikan demo

Cuplikan dari mode detail berikut mempersingkat baris koordinat dan progres. Koordinat berubah antareksekusi karena kunci dan skalar enkripsi dibangkitkan ulang.

```text
Verifikasi surat suara
  [     ] 0/5 suara sah
Pilihan demo: A, B, A, A, B
  DITOLAK  C2 diubah | Tanda tangan ECDSA tidak valid.
  DITERIMA P01 | [#    ] 1/5 suara sah
  ...
  DITOLAK  P01 dikirim ulang | Pemilih sudah mengirim suara.
  ...
  DITERIMA P05 | [#####] 5/5 suara sah

Penghitungan terenkripsi
Menjumlahkan 5 pasangan titik dan mendekripsi hasil agregat.
  R = jumlah C1
  S = jumlah C2
  S - dR = 3G

Hasil pemilihan
Kandidat A: 3 suara   Kandidat B: 2 suara
Total suara sah: 5
```

Paket P01 dengan $C_2$ yang diubah ditolak saat verifikasi ECDSA. Paket asli kemudian diterima. Saat paket asli dikirim ulang, pemeriksaan ID pemilih menemukan bahwa P01 sudah tercatat. Untuk hasil akhir, program membandingkan titik dekripsi agregat dengan $0G, G, 2G, 3G, 4G, 5G$. Kecocokan pada $3G$ berarti tiga surat suara berisi nilai 1 untuk Kandidat A. Dua dari lima suara yang tersisa bernilai 0 untuk Kandidat B.

## 6. Hasil pengujian dan pembahasan

Jalankan perintah berikut dari folder proyek setelah memasang dependensi. Pengujian menggunakan `unittest` bawaan Python.

```powershell
python -B -m unittest -v
```

Pada Windows dengan Python **3.13.5** dan PyCryptodome **3.23.0**, seluruh **7 pengujian otomatis** di [test_voting.py](test_voting.py) lulus. Satu pengujian mencakup 32 urutan pilihan, satu mencakup dua perubahan ciphertext, dan satu menjalankan kedua mode demo sebagai proses terpisah. Setiap pengujian penolakan di tingkat kotak suara memeriksa bahwa isi kotak suara tetap sama setelah paket ditolak.

| Skenario                                                     | Hasil yang diharapkan                         | Hasil aktual                                                                                                  |
| ------------------------------------------------------------ | --------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Semua 32 urutan A/B untuk lima pemilih                       | Total sama dengan hitungan langsung           | Seluruh 32 urutan cocok, termasuk semua A dan semua B.                                                        |
| Ubah $C_1$ atau $C_2$ sambil mempertahankan tanda tangan | Kedua varian ditolak                          | Verifikasi ECDSA gagal pada kedua varian. Kotak suara tetap kosong.                                           |
| Tandatangani paket P01 dengan kunci P02                      | Paket ditolak                                 | Verifikasi terhadap kunci publik P01 gagal.                                                                   |
| Gunakan ID pemilih di luar daftar                            | Paket ditolak                                 | Program melaporkan bahwa pemilih tidak terdaftar.                                                             |
| Gunakan UUID sesi berbeda pada paket yang ditandatangani     | Paket ditolak                                 | Program melaporkan bahwa paket berasal dari pemilihan lain.                                                   |
| Kirim paket sah dua kali                                     | Paket diterima satu kali                      | Kotak suara berisi satu surat suara dan menolak kiriman kedua.                                                |
| Jalankan `--demo` dan `--demo --detail`                  | Lima suara diterima dan dua percobaan ditolak | Kedua mode menghasilkan A = 3 dan B = 2. Mode detail menampilkan `S - dR = 3G`.                             |

Pemeriksaan terminal berikut melengkapi pengujian otomatis.

| Skenario | Hasil yang diharapkan | Hasil aktual |
| --- | --- | --- |
| Ketik `X` sebelum pilihan yang sah                         | Program mengulang prompt pemilih yang sama    | Prompt pemilih pertama muncul ulang dan demo input berakhir dengan lima suara diterima.                       |
| Hentikan input setelah satu suara                            | Program berhenti tanpa hasil pemilihan        | Terminal menampilkan pesan penghentian dan proses keluar dengan kode 1.                                       |
| Alihkan keluaran atau aktifkan `NO_COLOR`                  | Keluaran dapat dibaca dalam teks polos        | Keluaran yang dialihkan bebas kode ANSI. Uji fungsi warna dengan `NO_COLOR` mengembalikan mode tanpa warna. |

Kecocokan pada 32 urutan menguji seluruh masukan A/B untuk lima pemilih, termasuk titik identitas ketika A memperoleh nol suara. Uji dengan ciphertext yang berubah dan uji pengiriman ulang memeriksa dua hal berbeda. Perubahan ciphertext membuat tanda tangan gagal diverifikasi, sedangkan paket yang dikirim ulang ditolak oleh pemeriksaan ID pemilih meskipun tanda tangannya sah. Hasil ini menguji perilaku prototipe pada skenario tersebut.

## 7. Kesimpulan

EC ElGamal memungkinkan lima surat suara dijumlahkan sebagai pasangan titik dan dihitung dengan mendekripsi satu agregat. ECDSA memverifikasi paket sebelum dimasukkan ke kotak suara, sedangkan pemeriksaan ID pemilih mencegah satu pemilih dihitung dua kali. Pada skenario demo, hasil $3G$ memberikan tiga suara untuk A dan dua untuk B, dan penghitungan cocok dengan hitungan langsung pada seluruh 32 urutan pilihan.

