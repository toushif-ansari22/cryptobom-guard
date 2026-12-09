import hashlib
import ssl
from Crypto.Cipher import AES, DES
from Crypto.PublicKey import RSA

def fingerprint(card):
    return hashlib.md5(card.encode()).hexdigest()

def legacy_sig(data):
    return hashlib.sha1(data).hexdigest()

key = RSA.generate(1024)
legacy_cipher = DES.new(b"8bytekey", DES.MODE_ECB)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
good_cipher = AES.new(b"0" * 32, AES.MODE_GCM)
safe_ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
