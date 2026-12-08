"""
Uçtan uca otomatik test.
1) python server/server.py --rotate 5 --port 5055
2) python tests/test_end_to_end.py 127.0.0.1 5055
"""
import os
import queue
import sys
import tempfile
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from client.network import STMAClient   # noqa: E402

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 5000

def wait_for(q, kind, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            ev = q.get(timeout=0.2)
        except queue.Empty:
            continue
        if ev["type"] == kind:
            return ev
        if ev["type"] == "error" and kind != "error":
            raise AssertionError(f"Beklenmeyen hata: {ev['message']}")
    raise AssertionError(f"'{kind}' olayı gelmedi")

def new_client():
    q = queue.Queue()
    c = STMAClient(q.put)
    c.connect(HOST, PORT)
    wait_for(q, "connected")
    return c, q

suffix = uuid.uuid4().hex[:6]
ogr, deg = f"ogrenci_{suffix}", f"hoca_{suffix}"

c1, q1 = new_client()
c1.register(ogr, "sifre123", "ogrenci"); wait_for(q1, "register_ok")
c1.login(ogr, "sifre123"); wait_for(q1, "login_ok")
c2, q2 = new_client()
c2.register(deg, "sifre123", "degerlendirici"); wait_for(q2, "register_ok")
c2.login(deg, "sifre123"); wait_for(q2, "login_ok")
print("✔ Kayıt ve giriş (iki istemci)")

c1.send_chat(deg, "Merhaba hocam")
assert wait_for(q2, "chat")["text"] == "Merhaba hocam"
print("✔ Şifreli sohbet")

tmp = os.path.join(tempfile.gettempdir(), "staj_raporu.txt")
with open(tmp, "w", encoding="utf-8") as f:
    f.write("Yaz stajı raporu içeriği")
c1.send_document(deg, tmp)
wait_for(q1, "doc_ok")
doc = wait_for(q2, "document")
assert doc["signature_valid"] and doc["hash_ok"]
print("✔ İmzalı belge gönderildi, alıcıda imza doğrulandı")

c1.tamper_next = True
c1.send_document(deg, tmp)
assert "İmza" in wait_for(q1, "error")["message"]
c1.tamper_next = False
print("✔ İçeriği bozulmuş belge sunucu tarafından reddedildi")

wait_for(q1, "key_rotated", timeout=15)
wait_for(q2, "key_rotated", timeout=15)
time.sleep(0.5)
c2.send_chat(ogr, "Anahtar yenilendi, mesaj geliyor mu?")
assert "Anahtar yenilendi" in wait_for(q1, "chat")["text"]
print(f"✔ RSA yenilemesinden sonra (DES anahtarı #{c1.session_gen}) iletişim devam ediyor")

c2.close()
time.sleep(0.5)
c1.send_chat(deg, "Çevrimdışıyken gelen mesaj")
time.sleep(0.5)
c2, q2 = new_client()
c2.login(deg, "sifre123"); wait_for(q2, "login_ok")
assert wait_for(q2, "chat")["text"] == "Çevrimdışıyken gelen mesaj"
print("✔ Çevrimdışı kullanıcıya mesaj giriş yapınca teslim edildi")

print("\nTÜM TESTLER BAŞARILI")