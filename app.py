
import os
import json
import hashlib
import secrets

from flask import (
    Flask, render_template, request,
    redirect, url_for, flash
)

import mysql.connector
from dotenv import load_dotenv


# =====================================
# 1. KONFIGURASI APLIKASI
# =====================================

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv("FLASK_SECRET_KEY")


# =====================================
# 2. KONEKSI DATABASE MYSQL
# =====================================

def get_db():

    return mysql.connector.connect(
        host=os.getenv("DB_HOST"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        database=os.getenv("DB_NAME")
    )


# =====================================
# 3. KUNCI KRIPTOGRAFI
# =====================================

def get_key():

    key = os.getenv("XOR_SECRET_KEY")

    if not key:
        raise ValueError("Kunci XOR belum diatur!")

    return key.encode("utf-8")


# =====================================
# 4. ALGORITMA STREAM XOR
# =====================================

def xor_crypt(data, key, nonce):

    result = bytearray()
    counter = 0

    while len(result) < len(data):

        # Membuat keystream dengan SHA-256
        keystream = hashlib.sha256(
            key + nonce + counter.to_bytes(8, "big")
        ).digest()

        result.extend(keystream)

        counter += 1

    # Proses XOR
    ciphertext = bytes(
        a ^ b for a, b in zip(data, result)
    )

    return ciphertext


# =====================================
# 5. FUNGSI ENKRIPSI
# =====================================

def encrypt_data(data):

    key = get_key()

    # Membuat nonce acak
    nonce = secrets.token_bytes(16)

    # Mengubah data menjadi bytes
    plaintext = json.dumps(
        data,
        ensure_ascii=False
    ).encode("utf-8")

    # Mengenkripsi data
    ciphertext = xor_crypt(
        plaintext,
        key,
        nonce
    )

    return nonce.hex(), ciphertext.hex()


# =====================================
# 6. FUNGSI DEKRIPSI
# =====================================

def decrypt_data(nonce, ciphertext):

    key = get_key()

    nonce_bytes = bytes.fromhex(nonce)

    ciphertext_bytes = bytes.fromhex(ciphertext)

    # Mengembalikan ciphertext ke plaintext
    plaintext = xor_crypt(
        ciphertext_bytes,
        key,
        nonce_bytes
    )

    return json.loads(
        plaintext.decode("utf-8")
    )


# =====================================
# 7. READ - MENAMPILKAN DATA
# =====================================

@app.route("/")
def index():

    conn = get_db()

    cursor = conn.cursor()

    cursor.execute(
        "SELECT id, nonce, ciphertext FROM mahasiswa"
    )

    rows = cursor.fetchall()

    mahasiswa = []

    for row in rows:

        data = decrypt_data(
            row[1],
            row[2]
        )

        mahasiswa.append({
            "id": row[0],
            "nama": data["nama"],
            "nim": data["nim"],
            "email": data["email"]
        })

    cursor.close()
    conn.close()

    return render_template(
        "index.html",
        mahasiswa=mahasiswa
    )


# =====================================
# 8. CREATE - MENAMBAHKAN DATA
# =====================================

@app.route("/tambah", methods=["GET", "POST"])
def tambah():

    if request.method == "POST":

        data = {
            "nama": request.form["nama"].strip(),
            "nim": request.form["nim"].strip(),
            "email": request.form["email"].strip()
        }

        if not all(data.values()):

            flash("Semua data harus diisi!", "danger")

            return render_template(
                "form.html",
                mode="Tambah",
                data=data
            )

        # Enkripsi sebelum masuk database
        nonce, ciphertext = encrypt_data(data)

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO mahasiswa
            (nonce, ciphertext)
            VALUES (%s, %s)
            """,
            (nonce, ciphertext)
        )

        conn.commit()

        cursor.close()
        conn.close()

        flash("Data berhasil ditambahkan!", "success")

        return redirect(url_for("index"))

    return render_template(
        "form.html",
        mode="Tambah",
        data={}
    )


# =====================================
# 9. UPDATE - MENGUBAH DATA
# =====================================

@app.route("/edit/<int:id>", methods=["GET", "POST"])
def edit(id):

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT nonce, ciphertext
        FROM mahasiswa
        WHERE id=%s
        """,
        (id,)
    )

    row = cursor.fetchone()

    if row is None:

        cursor.close()
        conn.close()

        flash("Data tidak ditemukan!", "danger")

        return redirect(url_for("index"))

    if request.method == "POST":

        data = {
            "nama": request.form["nama"].strip(),
            "nim": request.form["nim"].strip(),
            "email": request.form["email"].strip()
        }

        if not all(data.values()):

            cursor.close()
            conn.close()

            flash("Semua data harus diisi!", "danger")

            return render_template(
                "form.html",
                mode="Edit",
                data=data
            )

        # Enkripsi kembali data yang diperbarui
        nonce, ciphertext = encrypt_data(data)

        cursor.execute(
            """
            UPDATE mahasiswa
            SET nonce=%s, ciphertext=%s
            WHERE id=%s
            """,
            (nonce, ciphertext, id)
        )

        conn.commit()

        cursor.close()
        conn.close()

        flash("Data berhasil diperbarui!", "success")

        return redirect(url_for("index"))

    # Dekripsi untuk menampilkan data pada form edit
    data = decrypt_data(row[0], row[1])

    cursor.close()
    conn.close()

    return render_template(
        "form.html",
        mode="Edit",
        data=data
    )


# =====================================
# 10. DELETE - MENGHAPUS DATA
# =====================================

@app.route("/hapus/<int:id>", methods=["POST"])
def hapus(id):

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute(
        "DELETE FROM mahasiswa WHERE id=%s",
        (id,)
    )

    conn.commit()

    cursor.close()
    conn.close()

    flash("Data berhasil dihapus!", "success")

    return redirect(url_for("index"))


# =====================================
# 11. MENJALANKAN APLIKASI
# =====================================

if __name__ == "__main__":

    app.run(debug=True)
