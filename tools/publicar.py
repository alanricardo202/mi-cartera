"""Cifra los periodos del dashboard "Mi cartera" y los deja listos en el repo.

Uso:  MICARTERA_CLAVE=... python3 tools/publicar.py ORIGEN

ORIGEN tiene subcarpetas semanas/ y meses/ con un <id>.json por periodo, con el
mismo formato que la base del artifact: {semana, cargado, parcial, hasta, rows, comp?}.
Cada archivo se cifra (AES-256-GCM, llave PBKDF2-SHA256 de la clave) a
data/<col>/<id>.enc.json y se regenera data/index.json. Luego: git add/commit/push.
"""
import base64, datetime, json, os, sys, glob
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(REPO, "data")
ITER = 200_000
KEEP = {"semanas": 16, "meses": 13}
b64 = lambda x: base64.b64encode(x).decode()

def enc(aes, obj):
    iv = os.urandom(12)
    return {"iv": b64(iv), "ct": b64(aes.encrypt(iv, json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode(), None))}

def main(src):
    clave = os.environ.get("MICARTERA_CLAVE") or sys.exit("Falta MICARTERA_CLAVE")
    idx_path = os.path.join(DATA, "index.json")
    idx = json.load(open(idx_path)) if os.path.exists(idx_path) else {}
    salt = base64.b64decode(idx["salt"]) if idx.get("salt") else os.urandom(16)
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=idx.get("iter", ITER)).derive(clave.encode())
    aes = AESGCM(key)
    if idx.get("check"):  # la clave tiene que ser la misma que ya usa la página
        try: aes.decrypt(base64.b64decode(idx["check"]["iv"]), base64.b64decode(idx["check"]["ct"]), None)
        except Exception: sys.exit("La clave no coincide con la publicada")
    n = 0
    for col in KEEP:
        os.makedirs(os.path.join(DATA, col), exist_ok=True)
        for f in sorted(glob.glob(os.path.join(src, col, "*.json"))):
            doc = json.load(open(f))
            pid = os.path.basename(f)[:-5]
            assert isinstance(doc.get("rows"), list) and doc["rows"], f"{f}: sin rows"
            doc.setdefault("semana", pid)
            json.dump(enc(aes, doc), open(os.path.join(DATA, col, pid + ".enc.json"), "w"))
            n += 1
    out = {"v": 2, "iter": idx.get("iter", ITER), "salt": b64(salt), "check": idx.get("check") or enc(aes, "ok"),
           "generado": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    for col, keep in KEEP.items():
        ids = sorted((os.path.basename(p)[:-9] for p in glob.glob(os.path.join(DATA, col, "*.enc.json"))), reverse=True)
        for old in ids[keep:]:
            os.remove(os.path.join(DATA, col, old + ".enc.json"))
        out[col] = ids[:keep]
    json.dump(out, open(idx_path, "w"), indent=1)
    print(f"ok: {n} periodos cifrados; semanas={len(out['semanas'])} meses={len(out['meses'])}")

if __name__ == "__main__":
    main(sys.argv[1])
