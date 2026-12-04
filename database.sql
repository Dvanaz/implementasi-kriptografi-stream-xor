
CREATE DATABASE IF NOT EXISTS db_kriptografi_xor;

USE db_kriptografi_xor;

CREATE TABLE IF NOT EXISTS mahasiswa (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nonce CHAR(32) NOT NULL,
    ciphertext LONGTEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
