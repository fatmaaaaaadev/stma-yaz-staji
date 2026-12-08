"""
STMA Sunucusu
Çalıştırma (proje ana klasöründen):  python server/server.py --port 5000 --rotate 120
"""
import argparse
import os
import queue
import socket
import sys
import threading
import time

# "python server/server.py" diye çalıştırıldığında common/ klasörünü bulabilmesi için:
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import crypto_utils as cu                      # noqa: E402
from common import protocol as proto                        # noqa: E402
from server.database import Database                       # noqa: E402

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")

# =====================================================================
# RSA anahtar yöneticisi: periyodik anahtar yenileme
# =====================================================================
class KeyManager:
    def __init__(self):
        self.lock = threading.Lock()
        self.keys: dict[int, object] = {}
        self.gen = 0
        self.rotated_at = 0.0
        self.rotate()

    def rotate(self) -> int:
        new_key = cu.generate_rsa_keypair()
        with self.lock:
            self.gen += 1
            self.keys[self.gen] = new_key
            for old in sorted(self.keys)[:-2]:     # önceki anahtarı kısa süre sakla
                del self.keys[old]
            self.rotated_at = time.time()
            return self.gen

    def current(self):
        with self.lock:
            return self.gen, self.keys[self.gen]

    def get(self, gen: int):
        with self.lock:
            return self.keys.get(gen)

# =====================================================================
# Sunucu
# =====================================================================
class STMAServer:
    def __init__(self, host: str, port: int, rotate_seconds: int):
        self.host, self.port, self.rotate_seconds = host, port, rotate_seconds
        self.db = Database(DATA_DIR)
        self.km = KeyManager()
        self.clients: dict[str, "ClientHandler"] = {}      # kullanıcı adı -> bağlantısı
        self.clients_lock = threading.Lock()
        self.events: "queue.Queue[tuple]" = queue.Queue()  # yönetici paneline olaylar
        self.running = False

    def log(self, level: str, text: str) -> None:
        ts = self.db.log(level, text)
        print(f"[{ts}] {level:8} {text}", flush=True)
        self.events.put(("log", ts, level, text))

    def start(self) -> None:
        self.running = True
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        self.sock.listen()
        gen, key = self.km.current()
        self.log("INFO", f"Sunucu {self.host}:{self.port} adresinde başladı. "
                         f"RSA#{gen} parmak izi {cu.key_fingerprint(cu.export_public_key(key))}")
        threading.Thread(target=self._accept_loop, daemon=True).start()
        threading.Thread(target=self._rotation_loop, daemon=True).start()

    def _accept_loop(self) -> None:
        while self.running:
            try:
                conn, addr = self.sock.accept()
            except OSError:
                break
            ClientHandler(self, conn, addr).start()     # her istemciye ayrı thread

    def _rotation_loop(self) -> None:
        while self.running:
            time.sleep(1)
            if time.time() - self.km.rotated_at >= self.rotate_seconds:
                self.rotate_keys()

    def rotate_keys(self) -> None:
        """Yeni RSA anahtar çifti üretir ve tüm istemcilere duyurur."""
        gen = self.km.rotate()
        _, key = self.km.current()
        pub = cu.export_public_key(key)
        self.log("SECURITY", f"RSA anahtarı yenilendi -> RSA#{gen} ({cu.key_fingerprint(pub)})")
        for h in self.online_handlers():
            h.safe_send({"type": "key_rotated", "rsa_gen": gen, "rsa_pub": pub})
        self.events.put(("keys",))

    # ------------------------------------------------------------ çevrimiçi kullanıcılar
    def online_handlers(self):
        with self.clients_lock:
            return list(self.clients.values())

    def add_online(self, handler: "ClientHandler") -> None:
        with self.clients_lock:
            old = self.clients.get(handler.username)
            self.clients[handler.username] = handler
        if old:
            old.safe_send({"type": "error", "message": "Başka bir yerden giriş yapıldı."})
            old.channel.close()
        self.broadcast_user_list()

    def remove_online(self, handler: "ClientHandler") -> None:
        with self.clients_lock:
            if self.clients.get(handler.username) is handler:
                del self.clients[handler.username]
        self.broadcast_user_list()

    def broadcast_user_list(self) -> None:
        with self.clients_lock:
            online = set(self.clients)
        users = [{"username": u["username"], "role": u["role"], "online": u["username"] in online}
                 for u in self.db.all_users()]
        for h in self.online_handlers():
            h.safe_send({"type": "user_list", "users": users})
        self.events.put(("users",))

    def handler_for(self, username: str):
        with self.clients_lock:
            return self.clients.get(username)

# =====================================================================
# Her istemci için bir iş parçacığı
# =====================================================================
class ClientHandler(threading.Thread):
    def __init__(self, server: STMAServer, conn: socket.socket, addr):
        super().__init__(daemon=True)
        self.server, self.addr = server, addr
        self.channel = proto.SecureChannel(conn)
        self.username: str | None = None
        self.role: str | None = None

    def safe_send(self, obj: dict) -> None:
        try:
            self.channel.send(obj)
        except (OSError, KeyError):
            pass

    # ------------------------------------------------------------ el sıkışma
    def handshake(self) -> bool:
        gen, key = self.server.km.current()
        self.channel.send_plain({"type": "server_hello", "rsa_gen": gen,
                                 "rsa_pub": cu.export_public_key(key)})
        msg = self.channel.recv()
        if not msg or msg.get("type") != "key_exchange":
            return False
        priv = self.server.km.get(msg["rsa_gen"])
        des_key = cu.rsa_decrypt(priv, cu.b64d(msg["enc_key"]))
        self.channel.add_key(1, des_key)
        self.server.log("INFO", f"{self.addr[0]} bağlandı, DES oturum anahtarı RSA#{gen} ile alındı")
        return True

    def run(self) -> None:
        try:
            if not self.handshake():
                return
            while True:
                msg = self.channel.recv()
                if msg is None:
                    break
                self.dispatch(msg)
        except (OSError, ValueError) as e:
            self.server.log("WARN", f"{self.addr[0]} bağlantı hatası: {e}")
        finally:
            if self.username:
                self.server.remove_online(self)
                self.server.log("INFO", f"{self.username} çıkış yaptı")
            self.channel.close()

    # ------------------------------------------------------------ mesaj yönlendirme
    def dispatch(self, msg: dict) -> None:
        kind = msg.get("type")
        if kind == "rekey":
            return self.on_rekey(msg)
        if kind == "register":
            return self.on_register(msg)
        if kind == "login":
            return self.on_login(msg)
        if not self.username:
            return self.safe_send({"type": "error", "message": "Önce giriş yapın."})
        if kind == "chat":
            return self.on_chat(msg)
        if kind == "send_doc":
            return self.on_document(msg)
        self.safe_send({"type": "error", "message": f"Bilinmeyen istek: {kind}"})

    def on_rekey(self, msg: dict) -> None:
        priv = self.server.km.get(msg["rsa_gen"])
        if priv is None:
            return
        des_key = cu.rsa_decrypt(priv, cu.b64d(msg["enc_key"]))
        self.channel.add_key(msg["session_gen"], des_key)
        self.server.log("SECURITY", f"{self.username or self.addr[0]}: yeni DES oturum anahtarı "
                                    f"(#{msg['session_gen']}) RSA#{msg['rsa_gen']} ile alındı")
        self.server.events.put(("users",))

    def on_register(self, msg: dict) -> None:
        username, password, role = msg["username"].strip(), msg["password"], msg["role"]
        if not username or len(password) < 4 or role not in proto.ROLES:
            return self.safe_send({"type": "error",
                                   "message": "Geçersiz kayıt bilgisi (şifre en az 4 karakter)."})
        if self.server.db.create_user(username, password, role):
            self.server.log("INFO", f"Yeni kullanıcı: {username} ({proto.ROLES[role]})")
            self.safe_send({"type": "register_ok"})
            self.server.broadcast_user_list()
        else:
            self.safe_send({"type": "error", "message": "Bu kullanıcı adı zaten var."})

    def on_login(self, msg: dict) -> None:
        user = self.server.db.check_login(msg["username"], msg["password"])
        if not user:
            self.server.log("SECURITY", f"Hatalı giriş denemesi: {msg['username']} ({self.addr[0]})")
            return self.safe_send({"type": "error", "message": "Kullanıcı adı veya şifre hatalı."})
        self.username, self.role = user["username"], user["role"]
        self.server.db.set_public_key(user["id"], msg["sign_pub"])   # imza açık anahtarı
        self.safe_send({"type": "login_ok", "username": self.username, "role": self.role})
        self.server.log("INFO", f"{self.username} giriş yaptı ({self.addr[0]}), imza anahtarı "
                                f"{cu.key_fingerprint(msg['sign_pub'])}")
        self.server.add_online(self)
        # Çevrimdışıyken gelenleri teslim et
        for m in self.server.db.pending_messages(self.username):
            self.safe_send({"type": "chat", "from": m["from"], "text": m["text"], "time": m["time"]})
            self.server.db.mark_message_delivered(m["id"])
        for d in self.server.db.pending_documents(self.username):
            self.safe_send({"type": "document", **d})
            self.server.db.mark_document_delivered(d["id"])

    def on_chat(self, msg: dict) -> None:
        to, text = msg["to"], msg["text"]
        if not self.server.db.get_user(to):
            return self.safe_send({"type": "error", "message": "Alıcı bulunamadı."})
        msg_id = self.server.db.save_message(self.username, to, text)
        target = self.server.handler_for(to)
        if target:
            target.safe_send({"type": "chat", "from": self.username, "text": text,
                              "time": time.strftime("%Y-%m-%d %H:%M:%S")})
            self.server.db.mark_message_delivered(msg_id)

    def on_document(self, msg: dict) -> None:
        to, doc_type = msg["to"], msg["doc_type"]
        if not self.server.db.get_user(to):
            return self.safe_send({"type": "error", "message": "Alıcı bulunamadı."})
        if proto.ROLE_DOC_TYPE[self.role] != doc_type:
            return self.safe_send({"type": "error", "message": "Bu rol bu belge türünü gönderemez."})
        content = cu.b64d(msg["content"])
        signer_pub = self.server.db.current_public_key(self.username)
        # --- DİJİTAL İMZA DOĞRULAMA ---
        if not cu.verify(cu.import_key(signer_pub), content, cu.b64d(msg["signature"])):
            self.server.log("SECURITY", f"İMZA HATASI: {self.username} -> {to} '{msg['filename']}' "
                                        f"belgesi reddedildi (içerik değiştirilmiş olabilir)")
            return self.safe_send({"type": "error", "message": "İmza doğrulanamadı! Belge reddedildi."})
        doc_id = self.server.db.save_document(self.username, to, doc_type, msg["filename"],
                                              content, msg["signature"], signer_pub)
        self.server.log("INFO", f"Belge alındı ve imza doğrulandı: {self.username} -> {to} "
                                f"'{msg['filename']}' ({len(content)} bayt, DB'de şifreli)")
        self.safe_send({"type": "doc_ok", "filename": msg["filename"]})
        self.server.events.put(("docs",))
        target = self.server.handler_for(to)
        if target:
            for d in self.server.db.pending_documents(to):
                if d["id"] == doc_id:
                    target.safe_send({"type": "document", **d})
                    self.server.db.mark_document_delivered(doc_id)

# =====================================================================
# Sistem Yöneticisi Paneli (tkinter)
# =====================================================================
def run_admin_gui(server: STMAServer) -> None:
    import tkinter as tk
    from tkinter import ttk

    root = tk.Tk()
    root.title("STMA - Sistem Yöneticisi Paneli")
    root.geometry("1000x680")

    top = ttk.Frame(root, padding=8)
    top.pack(fill="x")
    key_label = ttk.Label(top, font=("Segoe UI", 10, "bold"))
    key_label.pack(side="left")
    ttk.Button(top, text="RSA anahtarını şimdi yenile",
               command=lambda: threading.Thread(target=server.rotate_keys, daemon=True).start()
               ).pack(side="right")

    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=8, pady=4)

    # Sekme 1: çevrimiçi kullanıcılar
    f_users = ttk.Frame(nb)
    nb.add(f_users, text="Çevrimiçi kullanıcılar")
    users_tv = ttk.Treeview(f_users, columns=("u", "r", "ip", "g"), show="headings")
    for c, t, w in (("u", "Kullanıcı", 200), ("r", "Rol", 150), ("ip", "IP adresi", 200),
                    ("g", "DES oturum anahtarı #", 180)):
        users_tv.heading(c, text=t)
        users_tv.column(c, width=w)
    users_tv.pack(fill="both", expand=True)

    # Sekme 2: olay günlüğü
    f_logs = ttk.Frame(nb)
    nb.add(f_logs, text="Olay günlüğü (log)")
    logs_tv = ttk.Treeview(f_logs, columns=("t", "l", "e"), show="headings")
    for c, t, w in (("t", "Zaman", 150), ("l", "Seviye", 90), ("e", "Olay", 720)):
        logs_tv.heading(c, text=t)
        logs_tv.column(c, width=w)
    logs_tv.tag_configure("SECURITY", foreground="#b00020")
    logs_tv.tag_configure("WARN", foreground="#a15c00")
    sb = ttk.Scrollbar(f_logs, command=logs_tv.yview)
    logs_tv.configure(yscrollcommand=sb.set)
    sb.pack(side="right", fill="y")
    logs_tv.pack(fill="both", expand=True)

    # Sekme 3: veritabanındaki belgeler (şifreli halleri)
    f_docs = ttk.Frame(nb)
    nb.add(f_docs, text="Saklanan belgeler (şifreli)")
    docs_tv = ttk.Treeview(f_docs, columns=("id", "s", "r", "t", "f", "b", "c", "z"), show="headings")
    for c, t, w in (("id", "#", 40), ("s", "Gönderen", 100), ("r", "Alıcı", 100), ("t", "Tür", 110),
                    ("f", "Dosya", 150), ("b", "Bayt", 70), ("c", "Veritabanındaki hali (DES)", 260),
                    ("z", "Zaman", 140)):
        docs_tv.heading(c, text=t)
        docs_tv.column(c, width=w)
    docs_tv.pack(fill="both", expand=True)

    def refresh_users():
        users_tv.delete(*users_tv.get_children())
        for h in server.online_handlers():
            users_tv.insert("", "end", values=(h.username, proto.ROLES.get(h.role, h.role),
                                               f"{h.addr[0]}:{h.addr[1]}", h.channel.send_gen))

    def refresh_docs():
        docs_tv.delete(*docs_tv.get_children())
        for d in server.db.all_documents_raw():
            docs_tv.insert("", "end", values=(d["id"], d["sender"], d["receiver"],
                                              proto.DOC_TYPES.get(d["doc_type"]), d["filename"],
                                              d["size"], d["ciphertext"][:40] + "...", d["created_at"]))

    def refresh_key_label():
        gen, key = server.km.current()
        left = max(0, int(server.rotate_seconds - (time.time() - server.km.rotated_at)))
        key_label.config(text=f"Aktif RSA anahtarı: #{gen}   Parmak izi: "
                              f"{cu.key_fingerprint(cu.export_public_key(key))}   "
                              f"Sonraki yenileme: {left} sn   Port: {server.port}")

    def poll():
        try:
            while True:
                ev = server.events.get_nowait()
                if ev[0] == "log":
                    _, ts, level, text = ev
                    logs_tv.insert("", 0, values=(ts, level, text), tags=(level,))
                elif ev[0] in ("users", "keys"):
                    refresh_users()
                elif ev[0] == "docs":
                    refresh_docs()
        except queue.Empty:
            pass
        refresh_key_label()
        root.after(500, poll)

    refresh_docs()
    poll()
    root.mainloop()

def main() -> None:
    p = argparse.ArgumentParser(description="STMA sunucusu")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=proto.DEFAULT_PORT)
    p.add_argument("--rotate", type=int, default=120, help="RSA yenileme aralığı (saniye)")
    p.add_argument("--nogui", action="store_true", help="Yönetici paneli olmadan çalıştır")
    args = p.parse_args()

    server = STMAServer(args.host, args.port, args.rotate)
    server.start()
    if args.nogui:
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("Sunucu kapatılıyor.")
    else:
        run_admin_gui(server)

if __name__ == "__main__":
    main()
    