
import os
import json
import hashlib
import secrets

from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, abort
)

import mysql.connector
from dotenv import load_dotenv


# ==========================================
# 1. KONFIGURASI APLIKASI
# ==========================================

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv(
    "FLASK_SECRET_KEY",
    "flask-secret-development"
)


# ==========================================
# 2. KONEKSI DATABASE MYSQL
# ==========================================

def get_db():
    return mysql.connector.connect(
        host=os.getenv("DB_HOST", "localhost"),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD", ""),
        database=os.getenv(
            "DB_NAME",
            "db_kriptografi_xor"
        )
    )


# ==========================================
# 3. KUNCI KRIPTOGRAFI
# ==========================================

def get_key():

    key = os.getenv("XOR_SECRET_KEY")

    if not key:
        raise ValueError(
            "Kunci XOR belum diatur pada file .env!"
        )

    return key.encode("utf-8")


# ==========================================
# 4. ALGORITMA STREAM XOR
# ==========================================

def xor_crypt(data, key, nonce):

    keystream = bytearray()
    counter = 0

    while len(keystream) < len(data):

        block = hashlib.sha256(
            key + nonce + counter.to_bytes(8, "big")
        ).digest()

        keystream.extend(block)

        counter += 1

    result = bytes(
        a ^ b
        for a, b in zip(data, keystream)
    )

    return result


# ==========================================
# 5. FUNGSI ENKRIPSI
# ==========================================

def encrypt_data(data):

    key = get_key()

    nonce = secrets.token_bytes(16)

    plaintext = json.dumps(
        data,
        ensure_ascii=False
    ).encode("utf-8")

    ciphertext = xor_crypt(
        plaintext,
        key,
        nonce
    )

    return nonce.hex(), ciphertext.hex()


# ==========================================
# 6. FUNGSI DEKRIPSI
# ==========================================

def decrypt_data(nonce, ciphertext):

    key = get_key()

    nonce_bytes = bytes.fromhex(nonce)

    ciphertext_bytes = bytes.fromhex(ciphertext)

    plaintext = xor_crypt(
        ciphertext_bytes,
        key,
        nonce_bytes
    )

    return json.loads(
        plaintext.decode("utf-8")
    )


# ==========================================
# 7. DASHBOARD DAN READ DATA
# ==========================================

@app.route("/")
def index():

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT id, nonce, ciphertext
        FROM mahasiswa
        ORDER BY id DESC
        """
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
        mahasiswa=mahasiswa,
        total_data=len(mahasiswa)
    )


# ==========================================
# 8. CREATE - TAMBAH DATA
# ==========================================

@app.route("/tambah", methods=["GET", "POST"])
def tambah():

    if request.method == "POST":

        data = {
            "nama": request.form["nama"].strip(),
            "nim": request.form["nim"].strip(),
            "email": request.form["email"].strip()
        }

        if not all(data.values()):

            flash(
                "Semua data harus diisi!",
                "danger"
            )

            return render_template(
                "form.html",
                mode="Tambah",
                data=data
            )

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

        flash(
            "Data berhasil ditambahkan!",
            "success"
        )

        return redirect(url_for("index"))

    return render_template(
        "form.html",
        mode="Tambah",
        data={}
    )


# ==========================================
# 9. UPDATE - EDIT DATA
# ==========================================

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

        flash(
            "Data tidak ditemukan!",
            "danger"
        )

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

            flash(
                "Semua data harus diisi!",
                "danger"
            )

            return render_template(
                "form.html",
                mode="Edit",
                data=data
            )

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

        flash(
            "Data berhasil diperbarui!",
            "success"
        )

        return redirect(url_for("index"))

    data = decrypt_data(
        row[0],
        row[1]
    )

    cursor.close()
    conn.close()

    return render_template(
        "form.html",
        mode="Edit",
        data=data
    )


# ==========================================
# 10. DELETE - HAPUS DATA
# ==========================================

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

    flash(
        "Data berhasil dihapus!",
        "success"
    )

    return redirect(url_for("index"))


# ==========================================
# 11. DETAIL ENKRIPSI
# ==========================================

@app.route("/enkripsi/<int:id>")
def detail_enkripsi(id):

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT id, nonce, ciphertext
        FROM mahasiswa
        WHERE id=%s
        """,
        (id,)
    )

    row = cursor.fetchone()

    cursor.close()
    conn.close()

    if row is None:
        abort(404)

    data = decrypt_data(
        row[1],
        row[2]
    )

    return render_template(
        "enkripsi.html",
        id=row[0],
        nonce=row[1],
        ciphertext=row[2],
        data=data
    )


# ==========================================
# 12. PENJELASAN KRIPTOGRAFI
# ==========================================

@app.route("/tentang-kriptografi")
def tentang_kriptografi():

    return render_template(
        "tentang.html"
    )


# ==========================================
# 13. MENJALANKAN APLIKASI
# ==========================================

if __name__ == "__main__":

    app.run(
        debug=True
    )
