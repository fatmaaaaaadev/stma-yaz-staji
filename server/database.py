"""STMA - Veritabanı katmanı (SQLite). Mesaj ve belgeler DES ile şifreli saklanır."""
import os
import sqlite3
import threading
from datetime import datetime

from common import crypto_utils as cu

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL,
    pw_salt TEXT NOT NULL,
    pw_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS public_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    public_pem TEXT NOT NULL,
    valid_from TEXT NOT NULL,
    valid_to TEXT
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender TEXT NOT NULL,
    receiver TEXT NOT NULL,
    iv TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    created_at TEXT NOT NULL,
    delivered INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender TEXT NOT NULL,
    receiver TEXT NOT NULL,
    doc_type TEXT NOT NULL,
    filename TEXT NOT NULL,
    iv TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    signature TEXT NOT NULL,
    signer_pub TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    delivered INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    level TEXT NOT NULL,
    event TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

class Database:
    def __init__(self, data_dir: str):
        os.makedirs(data_dir, exist_ok=True)
        self.path = os.path.join(data_dir, "stma.db")
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.lock = threading.Lock()
        self.storage_key = self._load_storage_key(os.path.join(data_dir, "storage.key"))

    # --------------------------------------------------------- depolama anahtarı
    @staticmethod
    def _load_storage_key(path: str) -> bytes:
        if os.path.exists(path):
            with open(path, "rb") as f:
                return f.read()
        key = cu.generate_des_key()
        with open(path, "wb") as f:
            f.write(key)
        return key

    def _enc(self, data: bytes) -> tuple[str, str]:
        iv, ct = cu.des_encrypt(self.storage_key, data)
        return cu.b64e(iv), cu.b64e(ct)

    def _dec(self, iv: str, ct: str) -> bytes:
        return cu.des_decrypt(self.storage_key, cu.b64d(iv), cu.b64d(ct))

    def _exec(self, sql: str, params=()):
        with self.lock:
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur

    def _query(self, sql: str, params=()):
        with self.lock:
            return self.conn.execute(sql, params).fetchall()
# --------------------------------------------------------- kullanıcılar
    def create_user(self, username: str, password: str, role: str) -> bool:
        salt, pw_hash = cu.hash_password(password)
        try:
            self._exec("INSERT INTO users(username, role, pw_salt, pw_hash, created_at) "
                       "VALUES (?,?,?,?,?)", (username, role, salt, pw_hash, now()))
            return True
        except sqlite3.IntegrityError:      # kullanıcı adı zaten var
            return False

    def get_user(self, username: str):
        rows = self._query("SELECT * FROM users WHERE username=?", (username,))
        return rows[0] if rows else None

    def all_users(self):
        return self._query("SELECT username, role FROM users ORDER BY username")

    def check_login(self, username: str, password: str):
        user = self.get_user(username)
        if user and cu.check_password(password, user["pw_salt"], user["pw_hash"]):
            return user
        return None

    # --------------------------------------------------------- açık anahtarlar
    def set_public_key(self, user_id: int, public_pem: str) -> None:
        """Eski anahtarın süresini bitirir, yenisini kaydeder."""
        self._exec("UPDATE public_keys SET valid_to=? WHERE user_id=? AND valid_to IS NULL",
                   (now(), user_id))
        self._exec("INSERT INTO public_keys(user_id, public_pem, valid_from) VALUES (?,?,?)",
                   (user_id, public_pem, now()))

    def current_public_key(self, username: str) -> str | None:
        rows = self._query(
            "SELECT pk.public_pem FROM public_keys pk JOIN users u ON u.id=pk.user_id "
            "WHERE u.username=? AND pk.valid_to IS NULL ORDER BY pk.id DESC LIMIT 1", (username,))
        return rows[0]["public_pem"] if rows else None

# --------------------------------------------------------- mesajlar
    def save_message(self, sender: str, receiver: str, text: str) -> int:
        iv, ct = self._enc(text.encode("utf-8"))
        cur = self._exec("INSERT INTO messages(sender, receiver, iv, ciphertext, created_at) "
                         "VALUES (?,?,?,?,?)", (sender, receiver, iv, ct, now()))
        return cur.lastrowid

    def pending_messages(self, receiver: str):
        rows = self._query("SELECT * FROM messages WHERE receiver=? AND delivered=0 ORDER BY id",
                           (receiver,))
        return [{"id": r["id"], "from": r["sender"], "time": r["created_at"],
                 "text": self._dec(r["iv"], r["ciphertext"]).decode("utf-8")} for r in rows]

    def mark_message_delivered(self, msg_id: int) -> None:
        self._exec("UPDATE messages SET delivered=1 WHERE id=?", (msg_id,))

    # --------------------------------------------------------- belgeler
    def save_document(self, sender, receiver, doc_type, filename, content: bytes,
                      signature_b64, signer_pub) -> int:
        iv, ct = self._enc(content)
        cur = self._exec(
            "INSERT INTO documents(sender, receiver, doc_type, filename, iv, ciphertext, signature, "
            "signer_pub, sha256, size, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (sender, receiver, doc_type, filename, iv, ct, signature_b64, signer_pub,
             cu.sha256_hex(content), len(content), now()))
        return cur.lastrowid

    def _doc_to_dict(self, r) -> dict:
        return {"id": r["id"], "from": r["sender"], "to": r["receiver"], "doc_type": r["doc_type"],
                "filename": r["filename"], "signature": r["signature"], "signer_pub": r["signer_pub"],
                "sha256": r["sha256"], "size": r["size"], "time": r["created_at"],
                "content": cu.b64e(self._dec(r["iv"], r["ciphertext"]))}

    def pending_documents(self, receiver: str):
        rows = self._query("SELECT * FROM documents WHERE receiver=? AND delivered=0 ORDER BY id",
                           (receiver,))
        return [self._doc_to_dict(r) for r in rows]

    def mark_document_delivered(self, doc_id: int) -> None:
        self._exec("UPDATE documents SET delivered=1 WHERE id=?", (doc_id,))

    def all_documents_raw(self):
        """Yönetici paneli için: içerik ŞİFRELİ haliyle."""
        return self._query("SELECT id, sender, receiver, doc_type, filename, size, ciphertext, "
                           "created_at FROM documents ORDER BY id DESC")

    # --------------------------------------------------------- loglar
    def log(self, level: str, event: str) -> str:
        ts = now()
        self._exec("INSERT INTO logs(level, event, created_at) VALUES (?,?,?)", (level, event, ts))
        return ts

        