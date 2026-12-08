"""STMA İstemci - ağ katmanı (arayüzden bağımsız)."""
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import crypto_utils as cu      # noqa: E402
from common import protocol as proto        # noqa: E402

class STMAClient:
    def __init__(self, on_event):
        self.on_event = on_event
        self.channel: proto.SecureChannel | None = None
        self.server_rsa_gen = None
        self.server_rsa_pub = None
        self.session_gen = 0
        self.sign_key = None          # bu oturumun imza anahtar çifti
        self.username = None
        self.role = None
        self.tamper_next = False      # TEST: imzadan sonra içeriği boz

    # ------------------------------------------------------------ bağlantı
    def connect(self, host: str, port: int) -> None:
        sock = socket.create_connection((host, port), timeout=10)
        sock.settimeout(None)
        self.channel = proto.SecureChannel(sock)
        hello = self.channel.recv()
        if not hello or hello.get("type") != "server_hello":
            raise ConnectionError("Sunucudan beklenen yanıt gelmedi")
        self.server_rsa_gen = hello["rsa_gen"]
        self.server_rsa_pub = hello["rsa_pub"]
        self._send_new_session_key(first=True)
        threading.Thread(target=self._reader, daemon=True).start()
        self.on_event({"type": "connected", "rsa_gen": self.server_rsa_gen,
                       "fingerprint": cu.key_fingerprint(self.server_rsa_pub)})

    @property
    def connected(self) -> bool:
        return self.channel is not None

    def _send_new_session_key(self, first: bool = False) -> None:
        """Yeni DES anahtarı üretir, sunucunun RSA açık anahtarıyla şifreleyip yollar."""
        des_key = cu.generate_des_key()
        enc = cu.b64e(cu.rsa_encrypt(cu.import_key(self.server_rsa_pub), des_key))
        self.session_gen += 1
        if first:
            self.channel.send_plain({"type": "key_exchange", "rsa_gen": self.server_rsa_gen,
                                     "enc_key": enc})
        else:
            # eski anahtarla şifreli gönderilir, sonra yeni anahtara geçilir
            self.channel.send({"type": "rekey", "rsa_gen": self.server_rsa_gen,
                               "session_gen": self.session_gen, "enc_key": enc})
        self.channel.add_key(self.session_gen, des_key)

    def _reader(self) -> None:
        try:
            while True:
                msg = self.channel.recv()
                if msg is None:
                    break
                if msg["type"] == "key_rotated":
                    self.server_rsa_gen = msg["rsa_gen"]
                    self.server_rsa_pub = msg["rsa_pub"]
                    self._send_new_session_key()
                    msg = {"type": "key_rotated", "rsa_gen": msg["rsa_gen"],
                           "session_gen": self.session_gen,
                           "fingerprint": cu.key_fingerprint(msg["rsa_pub"])}
                elif msg["type"] == "document":
                    msg = self._check_document(msg)
                elif msg["type"] == "login_ok":
                    self.username, self.role = msg["username"], msg["role"]
                self.on_event(msg)
        except (OSError, ValueError) as e:
            self.on_event({"type": "error", "message": f"Bağlantı hatası: {e}"})
        self.channel = None
        self.on_event({"type": "disconnected"})

    def _check_document(self, msg: dict) -> dict:
        """Alıcı tarafında imzayı TEKRAR doğrular."""
        content = cu.b64d(msg["content"])
        msg["content_bytes"] = content
        msg["signature_valid"] = cu.verify(cu.import_key(msg["signer_pub"]), content,
                                           cu.b64d(msg["signature"]))
        msg["hash_ok"] = cu.sha256_hex(content) == msg["sha256"]
        return msg

    # ------------------------------------------------------------ istekler
    def register(self, username: str, password: str, role: str) -> None:
        self.channel.send({"type": "register", "username": username, "password": password,
                           "role": role})

    def login(self, username: str, password: str) -> None:
        self.sign_key = cu.generate_rsa_keypair()     # her girişte yeni imza anahtarı
        self.channel.send({"type": "login", "username": username, "password": password,
                           "sign_pub": cu.export_public_key(self.sign_key)})

    def send_chat(self, to: str, text: str) -> None:
        self.channel.send({"type": "chat", "to": to, "text": text})

    def send_document(self, to: str, path: str) -> None:
        with open(path, "rb") as f:
            content = f.read()
        signature = cu.sign(self.sign_key, content)
        if self.tamper_next:                     # sadece test/gösterim amaçlı
            content = content + b" [DEGISTIRILDI]"
        self.channel.send({"type": "send_doc", "to": to,
                           "doc_type": proto.ROLE_DOC_TYPE[self.role],
                           "filename": os.path.basename(path),
                           "content": cu.b64e(content), "signature": cu.b64e(signature)})

    def close(self) -> None:
        if self.channel:
            self.channel.close()