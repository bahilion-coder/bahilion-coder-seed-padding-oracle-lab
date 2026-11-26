#!/usr/bin/python3
# Skeleton for Missions 3 and 4: automate the padding oracle attack for ALL blocks.
# Level 1 : 10.1.26.11 port 5000 (fixed key/IV)      Level 2 : 10.1.26.11 port 6000 (new key + IV per connection)
# Stay inside ONE connection while you attack a ciphertext (the key does not change inside a connection).
import socket
from binascii import hexlify, unhexlify

def xor(a, b):
    return bytearray(x ^ y for x, y in zip(a, b))

class PaddingOracle:
    def __init__(self, host, port):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.connect((host, port))
        self.f = self.s.makefile('rb')
        self.ctext = unhexlify(self.f.readline().strip())     # IV + ciphertext

    def valid(self, ctext: bytes) -> bool:
        self.s.send(hexlify(ctext) + b'\n')
        return self.f.readline().strip() == b'Valid'

    def raw(self, line: bytes) -> str:                         # e.g. b"MESSAGE <text>" (Level 1 only)
        self.s.send(line + b'\n')
        return self.f.readline().decode().strip()

def decrypt_block(oracle, prev, cur):
    """Return the intermediate value D = AES_decrypt(cur) of ONE block. prev is the block before it."""
    D = bytearray(16)
    # TODO: for K = 1..16 find the byte value i of CC1[16-K] that gives valid padding 0x0K,
    #       using the already known bytes of D to set the bytes after it. (Beware of K = 1: false positives!)
    return D

if __name__ == "__main__":
    oracle = PaddingOracle('10.1.26.11', 5000)         # change to 6000 for Mission 4
    data = bytearray(oracle.ctext)
    blocks = [data[i:i+16] for i in range(0, len(data), 16)]    # blocks[0] is the IV
    plain = b''
    # TODO: for every ciphertext block n >= 1:  P_n = blocks[n-1] XOR D_n
    # TODO: remove the PKCS#7 padding of the last block and print the message
    print(plain)
