"""STMA İstemcisi (Öğrenci / Değerlendirici). Çalıştırma: python client/client.py"""
import os
import queue
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import protocol as proto          # noqa: E402
from client.network import STMAClient          # noqa: E402

RECEIVED_DIR = os.path.join(os.path.expanduser("~"), "Downloads", "STMA_gelen_belgeler")

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("STMA - Yaz Stajı Yönetim Uygulaması")
        self.geometry("980x640")
        self.events: "queue.Queue[dict]" = queue.Queue()
        self.client = STMAClient(self.events.put)      # ağ olayları kuyruğa gelir
        self.users: list[dict] = []
        self.chat_target: str | None = None
        self.chat_log: dict[str, list[str]] = {}
        self.documents: list[dict] = []
        self.status = tk.StringVar(value="Bağlı değil")
        self.build_login()
        ttk.Label(self, textvariable=self.status, relief="sunken", anchor="w",
                  padding=4).pack(side="bottom", fill="x")
        self.after(100, self.poll_events)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    # ================================================================ giriş ekranı
    def build_login(self):
        self.login_frame = f = ttk.Frame(self, padding=30)
        f.pack(expand=True)
        ttk.Label(f, text="STMA Giriş", font=("Segoe UI", 18, "bold")).grid(
            row=0, column=0, columnspan=2, pady=10)
        self.v_host = tk.StringVar(value="127.0.0.1")
        self.v_port = tk.StringVar(value=str(proto.DEFAULT_PORT))
        self.v_user = tk.StringVar()
        self.v_pass = tk.StringVar()
        self.v_role = tk.StringVar(value=proto.ROLES[proto.ROLE_STUDENT])
        rows = (("Sunucu IP", ttk.Entry(f, textvariable=self.v_host, width=28)),
                ("Port", ttk.Entry(f, textvariable=self.v_port, width=28)),
                ("Kullanıcı adı", ttk.Entry(f, textvariable=self.v_user, width=28)),
                ("Şifre", ttk.Entry(f, textvariable=self.v_pass, show="*", width=28)),
                ("Rol (sadece kayıt)", ttk.Combobox(f, textvariable=self.v_role, state="readonly",
                                                    values=list(proto.ROLES.values()), width=26)))
        for i, (label, widget) in enumerate(rows, start=1):
            ttk.Label(f, text=label).grid(row=i, column=0, sticky="e", padx=6, pady=4)
            widget.grid(row=i, column=1, pady=4)
        btns = ttk.Frame(f)
        btns.grid(row=7, column=0, columnspan=2, pady=12)
        ttk.Button(btns, text="Kayıt Ol", command=self.do_register).pack(side="left", padx=6)
        ttk.Button(btns, text="Giriş Yap", command=self.do_login).pack(side="left", padx=6)

    def ensure_connected(self) -> bool:
        if self.client.connected:
            return True
        try:
            self.client.connect(self.v_host.get().strip(), int(self.v_port.get()))
            return True
        except (OSError, ValueError) as e:
            messagebox.showerror("Bağlantı hatası", f"Sunucuya bağlanılamadı:\n{e}")
            return False

    def _creds(self):
        u, p = self.v_user.get().strip(), self.v_pass.get()
        if not u or not p:
            messagebox.showwarning("Eksik bilgi", "Kullanıcı adı ve şifre girin.")
            return None
        return u, p

    def do_register(self):
        creds = self._creds()
        if creds and self.ensure_connected():
            role = {v: k for k, v in proto.ROLES.items()}[self.v_role.get()]
            self.client.register(*creds, role)

    def do_login(self):
        creds = self._creds()
        if creds and self.ensure_connected():
            self.status.set("İmza anahtar çifti (RSA-2048) üretiliyor ve giriş yapılıyor...")
            threading.Thread(target=self.client.login, args=creds, daemon=True).start()

    # ================================================================ ana ekran
    def build_main(self):
        self.login_frame.destroy()
        self.title(f"STMA - {self.client.username} ({proto.ROLES[self.client.role]})")
        main = ttk.PanedWindow(self, orient="horizontal")
        main.pack(fill="both", expand=True, padx=6, pady=6)

        left = ttk.Frame(main, padding=4)                          # sol: kullanıcılar
        main.add(left, weight=1)
        ttk.Label(left, text="Kullanıcılar", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        self.users_lb = tk.Listbox(left, width=28, exportselection=False)
        self.users_lb.pack(fill="both", expand=True)
        self.users_lb.bind("<<ListboxSelect>>", self.on_select_user)

        mid = ttk.Frame(main, padding=4)                           # orta: sohbet
        main.add(mid, weight=3)
        self.chat_title = ttk.Label(mid, text="Sohbet için soldan bir kullanıcı seçin",
                                    font=("Segoe UI", 11, "bold"))
        self.chat_title.pack(anchor="w")
        self.chat_text = tk.Text(mid, state="disabled", wrap="word", height=18)
        self.chat_text.pack(fill="both", expand=True)
        entry_row = ttk.Frame(mid)
        entry_row.pack(fill="x", pady=4)
        self.chat_entry = ttk.Entry(entry_row)
        self.chat_entry.pack(side="left", fill="x", expand=True)
        self.chat_entry.bind("<Return>", lambda e: self.do_send_chat())
        ttk.Button(entry_row, text="Gönder", command=self.do_send_chat).pack(side="left", padx=4)

        doc_frame = ttk.LabelFrame(mid, text="Belgeler", padding=4)  # belgeler
        doc_frame.pack(fill="both", expand=True)
        bar = ttk.Frame(doc_frame)
        bar.pack(fill="x")
        doc_name = proto.DOC_TYPES[proto.ROLE_DOC_TYPE[self.client.role]]
        ttk.Button(bar, text=f"{doc_name} gönder (imzalı)", command=self.do_send_doc).pack(side="left")
        self.v_tamper = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="TEST: imzaladıktan sonra içeriği boz",
                        variable=self.v_tamper).pack(side="left", padx=10)
        ttk.Button(bar, text="Seçili belgeyi kaydet", command=self.do_save_doc).pack(side="right")
        self.docs_tv = ttk.Treeview(doc_frame, columns=("f", "t", "n", "s", "z"),
                                    show="headings", height=6)
        for c, t, w in (("f", "Kimden", 110), ("t", "Tür", 150), ("n", "Dosya", 180),
                        ("s", "İmza", 130), ("z", "Zaman", 140)):
            self.docs_tv.heading(c, text=t)
            self.docs_tv.column(c, width=w)
        self.docs_tv.tag_configure("bad", foreground="#b00020")
        self.docs_tv.tag_configure("good", foreground="#1b5e20")
        self.docs_tv.pack(fill="both", expand=True)

    # ================================================================ olaylar
    def poll_events(self):
        try:
            while True:
                self.handle(self.events.get_nowait())
        except queue.Empty:
            pass
        self.after(100, self.poll_events)

    def handle(self, ev: dict):
        t = ev["type"]
        if t == "connected":
            self.status.set(f"Bağlandı. Sunucu RSA#{ev['rsa_gen']} ({ev['fingerprint']}), "
                            f"DES oturum anahtarı #1 gönderildi.")
        elif t == "register_ok":
            messagebox.showinfo("Kayıt", "Kayıt başarılı. Şimdi giriş yapabilirsiniz.")
        elif t == "login_ok":
            self.build_main()
            self.status.set(f"Giriş yapıldı: {ev['username']}. Tüm trafik DES ile şifreli.")
        elif t == "user_list":
            self.users = [u for u in ev["users"] if u["username"] != self.client.username]
            self.refresh_users()
        elif t == "chat":
            self.add_chat(ev["from"], f"[{ev['time'][11:16]}] {ev['from']}: {ev['text']}")
        elif t == "document":
            self.documents.append(ev)
            ok = ev["signature_valid"] and ev["hash_ok"]
            self.docs_tv.insert("", "end", iid=str(len(self.documents) - 1),
                                tags=("good" if ok else "bad",),
                                values=(ev["from"], proto.DOC_TYPES.get(ev["doc_type"]), ev["filename"],
                                        "✔ Geçerli" if ok else "✖ GEÇERSİZ", ev["time"]))
            self.status.set(f"Yeni belge: {ev['filename']} ({ev['from']}), imza "
                            f"{'doğrulandı' if ok else 'DOĞRULANAMADI'}")
        elif t == "doc_ok":
            messagebox.showinfo("Belge", f"'{ev['filename']}' imzalı ve şifreli olarak gönderildi.")
        elif t == "key_rotated":
            self.status.set(f"Sunucu RSA anahtarını yeniledi (RSA#{ev['rsa_gen']}, {ev['fingerprint']}). "
                            f"Yeni DES oturum anahtarı #{ev['session_gen']} gönderildi.")
        elif t == "error":
            messagebox.showerror("Hata", ev["message"])
        elif t == "disconnected":
            self.status.set("Sunucu bağlantısı kesildi.")

    def refresh_users(self):
        if not hasattr(self, "users_lb"):
            return
        self.users_lb.delete(0, "end")
        for u in self.users:
            dot = "●" if u["online"] else "○"
            self.users_lb.insert("end", f"{dot} {u['username']} ({proto.ROLES[u['role']]})")
            if u["username"] == self.chat_target:
                self.users_lb.selection_set("end")

    def on_select_user(self, _e=None):
        sel = self.users_lb.curselection()
        if not sel:
            return
        self.chat_target = self.users[sel[0]]["username"]
        self.chat_title.config(text=f"Sohbet: {self.chat_target}")
        self.render_chat()

    def add_chat(self, other: str, line: str):
        self.chat_log.setdefault(other, []).append(line)
        if other == self.chat_target:
            self.render_chat()
        else:
            self.status.set(f"{other} kullanıcısından yeni mesaj")

    def render_chat(self):
        self.chat_text.config(state="normal")
        self.chat_text.delete("1.0", "end")
        self.chat_text.insert("end", "\n".join(self.chat_log.get(self.chat_target, [])))
        self.chat_text.config(state="disabled")
        self.chat_text.see("end")

    def do_send_chat(self):
        text = self.chat_entry.get().strip()
        if not text or not self.chat_target:
            return
        self.client.send_chat(self.chat_target, text)
        self.add_chat(self.chat_target, f"Ben: {text}")
        self.chat_entry.delete(0, "end")

    def do_send_doc(self):
        if not self.chat_target:
            messagebox.showwarning("Alıcı", "Önce soldan belgeyi göndereceğiniz kişiyi seçin.")
            return
        path = filedialog.askopenfilename(title="Gönderilecek belgeyi seçin")
        if path:
            self.client.tamper_next = self.v_tamper.get()
            threading.Thread(target=self.client.send_document, args=(self.chat_target, path),
                             daemon=True).start()

    def do_save_doc(self):
        sel = self.docs_tv.selection()
        if not sel:
            return
        doc = self.documents[int(sel[0])]
        if not (doc["signature_valid"] and doc["hash_ok"]):
            if not messagebox.askyesno("Uyarı", "Bu belgenin imzası geçersiz. Yine de kaydedilsin mi?"):
                return
        os.makedirs(RECEIVED_DIR, exist_ok=True)
        path = os.path.join(RECEIVED_DIR, f"{doc['id']}_{doc['filename']}")
        with open(path, "wb") as f:
            f.write(doc["content_bytes"])
        messagebox.showinfo("Kaydedildi", f"Belge kaydedildi:\n{path}")

    def on_close(self):
        self.client.close()
        self.destroy()

if __name__ == "__main__":
    App().mainloop()