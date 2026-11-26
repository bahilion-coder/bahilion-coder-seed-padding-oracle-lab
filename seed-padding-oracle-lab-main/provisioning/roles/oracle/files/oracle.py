#!/usr/bin/env python3
"""Padding oracle servers of the lab (re-implementation of the SEED Padding Oracle Lab oracles).

  Level 1  TCP 5000  fixed key + fixed IV 0102030405060708 0102030405060708, 29-byte secret message
  Level 2  TCP 6000  new random key and IV for EVERY connection, long secret message

Protocol (same as the SEED oracle): on connect the server sends  hex(IV + ciphertext)\\n .
Each line from the client is  hex(IV + ciphertext)  and is answered with  Valid  or  Invalid
(PKCS#7 padding check after AES-128-CBC decryption). Malformed input gets  Error .

Level 1 extra commands (proof of work, how the lab hands out the flags of Missions 2 and 3):
  ANSWER <hex>    the last n (6..16) bytes of the intermediate value D2 = AES_decrypt(C2)   -> FLAG(M2)=...
  MESSAGE <text>  the complete plaintext of the Level-1 secret message                       -> FLAG(M3)=...
Secrets are read from root-only files; no student has a shell on this machine.
"""
import hashlib, os, socketserver, sys, threading
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SECRETS = os.environ.get("LAB_SECRETS", "/opt/lab/secrets")
BIND = os.environ.get("LAB_BIND", "0.0.0.0")
P1 = int(os.environ.get("LAB_PORT1", "5000"))
P2 = int(os.environ.get("LAB_PORT2", "6000"))
IV1 = bytes.fromhex("0102030405060708") * 2


def secret(name):
    with open(os.path.join(SECRETS, name), "rb") as f:
        return f.read().rstrip(b"\n")


def aes_cbc(key, iv, data, enc):
    c = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    x = c.encryptor() if enc else c.decryptor()
    return x.update(data) + x.finalize()


def aes_ecb_dec(key, block):
    x = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend()).decryptor()
    return x.update(block) + x.finalize()


def pad(b):
    n = 16 - len(b) % 16
    return b + bytes([n]) * n


def valid_padding(p):
    n = p[-1]
    return 1 <= n <= 16 and p[-n:] == bytes([n]) * n


# ----- per-sandbox material (derived from root-only APG values; unpredictable for the student)
M2 = secret("m2")
M3 = secret("m3")
M4 = secret("m4")
KEY1 = hashlib.sha256(b"L1-key|" + M2 + M3).digest()[:16]
MSG1 = hashlib.sha256(b"L1-msg|" + M3).hexdigest()[:29].encode()      # 29 bytes -> 2 blocks, like the SEED lab
CT1 = aes_cbc(KEY1, IV1, pad(MSG1), True)


class Handler(socketserver.StreamRequestHandler):
    def setup(self):
        super().setup()
        self.request.settimeout(900)

    def say(self, s):
        self.wfile.write(s.encode() + b"\n")
        self.wfile.flush()

    def handle(self):
        level = self.server.level
        if level == 1:
            key, first, msg = KEY1, IV1 + CT1, MSG1
        else:
            key, iv = os.urandom(16), os.urandom(16)
            msg = M4
            first = iv + aes_cbc(key, iv, pad(msg), True)
        self.say(first.hex())
        ct_last_two = first[-32:]                       # C1 || C2 of the original message (level 1)
        while True:
            try:
                line = self.rfile.readline(70000)
            except Exception:
                return
            if not line:
                return
            line = line.strip()
            try:
                if level == 1 and line.startswith(b"ANSWER "):
                    tail = bytes.fromhex(line[7:].decode())
                    d2 = aes_ecb_dec(key, ct_last_two[16:32])
                    if 6 <= len(tail) <= 16 and d2[16 - len(tail):] == tail:
                        self.say("FLAG(M2)=" + M2.decode("utf-8", "replace"))
                    else:
                        self.say("Wrong")
                    continue
                if level == 1 and line.startswith(b"MESSAGE "):
                    if line[8:] == msg:
                        self.say("FLAG(M3)=" + M3.decode("utf-8", "replace"))
                    else:
                        self.say("Wrong")
                    continue
                data = bytes.fromhex(line.decode())
                if len(data) < 32 or len(data) % 16:
                    self.say("Error")
                    continue
                p = aes_cbc(key, data[:16], data[16:], False)
                self.say("Valid" if valid_padding(p) else "Invalid")
            except Exception:
                self.say("Error")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    servers = []
    for lvl, port in ((1, P1), (2, P2)):
        s = Server((BIND, port), Handler)
        s.level = lvl
        servers.append(s)
        threading.Thread(target=s.serve_forever, daemon=True).start()
    threading.Event().wait()


if __name__ == "__main__":
    main()
