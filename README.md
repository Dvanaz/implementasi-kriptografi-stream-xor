# IMPLEMENTASI KRIPTOGRAFI STREAM XOR

## 1. Deskripsi Aplikasi

Aplikasi ini merupakan simulasi CRUD (Create, Read, Update, Delete) data mahasiswa menggunakan bahasa pemrograman Python, framework Flask, dan database MySQL.

Aplikasi menerapkan algoritma kriptografi simetris Stream XOR untuk mengenkripsi data mahasiswa sebelum disimpan ke database.

## 2. Fitur Aplikasi

- **Create:** Menambahkan data mahasiswa.
- **Read:** Menampilkan data mahasiswa melalui proses dekripsi.
- **Update:** Mengubah data mahasiswa dan mengenkripsinya kembali.
- **Delete:** Menghapus data mahasiswa dari database.

## 3. Teknologi yang Digunakan

- Python
- Flask
- MySQL
- HTML
- Bootstrap
- SHA-256
- Stream XOR

## 4. Implementasi Kriptografi Stream XOR

Proses enkripsi menggunakan operasi XOR antara plaintext dan keystream.

Rumus enkripsi:

C = P XOR K

Rumus dekripsi:

P = C XOR K

Keterangan:
- P = Plaintext (data asli)
- K = Keystream (aliran kunci)
- C = Ciphertext (data terenkripsi)

Keystream dibentuk menggunakan SHA-256 dengan kombinasi kunci rahasia, nonce, dan counter.

## 5. Struktur Database

Nama database: `db_kriptografi_xor`

Nama tabel: `mahasiswa`

Kolom:
- id
- nonce
- ciphertext
- created_at

Data mahasiswa disimpan dalam bentuk terenkripsi.

## 6. Cara Menjalankan Aplikasi

1. Install Python dan XAMPP.
2. Jalankan MySQL melalui XAMPP.
3. Import file `database.sql` melalui phpMyAdmin.
4. Buat virtual environment:

   `py -m venv venv`

5. Aktifkan virtual environment:

   `.\venv\Scripts\Activate.ps1`

6. Install library:

   `pip install -r requirements.txt`

7. Buat file `.env` dan sesuaikan konfigurasi database serta kunci rahasia.
8. Jalankan aplikasi:

   `python app.py`

9. Buka browser melalui alamat:

   `http://127.0.0.1:5000`

## 7. File Database

File `database.sql` digunakan untuk membuat database dan tabel.

File `db_kriptografi_xor_dump.sql` merupakan hasil export database MySQL.

## 8. Catatan

Aplikasi ini dibuat untuk memenuhi tugas Sesi 6 mata kuliah Kriptografi dan Steganografi sebagai simulasi pembelajaran algoritma Stream XOR.
