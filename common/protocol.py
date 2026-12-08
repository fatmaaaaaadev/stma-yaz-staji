"""STMA - İletişim protokolü: uzunluk önekli JSON çerçeveleri + DES ile şifreli kanal."""
import json
import socket
import struct
import threading

from common import crypto_utils as cu

MAX_FRAME = 50 * 1024 * 1024   # 50 MB
DEFAULT_PORT = 5000

def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    """Tam olarak n bayt gelene kadar okur."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf

def send_frame(sock: socket.socket, obj: dict) -> None:
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    sock.sendall(struct.pack(">I", len(data)) + data)   # 4 bayt uzunluk + veri

def recv_frame(sock: socket.socket) -> dict | None:
    header = _recv_exact(sock, 4)
    if header is None:
        return None
    (length,) = struct.unpack(">I", header)
    if length > MAX_FRAME:
        raise ValueError("Çerçeve çok büyük")
    data = _recv_exact(sock, length)
    if data is None:
        return None
    return json.loads(data.decode("utf-8"))
class SecureChannel:
    """Bir soket üzerinde DES ile şifreli JSON mesajlaşması."""

    KEEP_OLD_KEYS = 3   # yenilemeden sonra yoldaki eski mesajlar için

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.keys: dict[int, bytes] = {}   # gen numarası -> DES anahtarı
        self.send_gen = 0                  # gönderirken kullanılan anahtarın numarası
        self._lock = threading.Lock()

    def add_key(self, gen: int, key: bytes, use_for_sending: bool = True) -> None:
        with self._lock:
            self.keys[gen] = key
            if use_for_sending:
                self.send_gen = gen
            for old in sorted(self.keys)[:-self.KEEP_OLD_KEYS]:
                del self.keys[old]

    def send_plain(self, obj: dict) -> None:
        """Şifresiz gönderim (sadece el sıkışmada)."""
        with self._lock:
            send_frame(self.sock, obj)

    def send(self, obj: dict) -> None:
        with self._lock:
            key = self.keys[self.send_gen]
            iv, ct = cu.des_encrypt(key, json.dumps(obj, ensure_ascii=False).encode("utf-8"))
            send_frame(self.sock, {"type": "secure", "gen": self.send_gen,
                                   "iv": cu.b64e(iv), "data": cu.b64e(ct)})

    def recv(self) -> dict | None:
        """Bir mesaj okur, şifreliyse çözer. Bağlantı kapanırsa None döner."""
        frame = recv_frame(self.sock)
        if frame is None:
            return None
        if frame.get("type") != "secure":
            return frame
        key = self.keys.get(frame["gen"])
        if key is None:
            raise ValueError(f"Bilinmeyen oturum anahtarı: {frame['gen']}")
        plain = cu.des_decrypt(key, cu.b64d(frame["iv"]), cu.b64d(frame["data"]))
        return json.loads(plain.decode("utf-8"))

    def close(self) -> None:
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
    # Rol ve belge türleri
ROLE_STUDENT = "ogrenci"
ROLE_EVALUATOR = "degerlendirici"
ROLES = {ROLE_STUDENT: "Öğrenci", ROLE_EVALUATOR: "Değerlendirici"}

DOC_INTERNSHIP = "staj_raporu"
DOC_EVALUATION = "degerlendirme"
DOC_TYPES = {DOC_INTERNSHIP: "Staj Raporu", DOC_EVALUATION: "Değerlendirme Raporu"}
ROLE_DOC_TYPE = {ROLE_STUDENT: DOC_INTERNSHIP, ROLE_EVALUATOR: DOC_EVALUATION}