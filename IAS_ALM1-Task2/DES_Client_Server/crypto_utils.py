from Crypto.Cipher import DES
from Crypto.Random import get_random_bytes

BLOCK = 8

def key_bytes(key: str) -> bytes:
    b = key.encode('utf-8')
    if len(b) != 8:
        raise ValueError('DES key must be exactly 8 UTF-8 bytes')
    return b

def pad(data: bytes) -> bytes:
    n = BLOCK - len(data) % BLOCK
    return data + bytes([n]) * n

def unpad(data: bytes) -> bytes:
    if not data or len(data) % BLOCK:
        raise ValueError('Invalid DES padded data')
    n = data[-1]
    if n < 1 or n > BLOCK or data[-n:] != bytes([n]) * n:
        raise ValueError('Invalid DES padding')
    return data[:-n]

def encrypt_file(path, key: bytes):
    iv = get_random_bytes(BLOCK)
    cipher = DES.new(key, DES.MODE_CBC, iv)
    with open(path, 'rb') as f:
        data = f.read()
    return iv, cipher.encrypt(pad(data))

def decrypt_bytes(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(iv) != BLOCK or len(ciphertext) == 0 or len(ciphertext) % BLOCK:
        raise ValueError('Invalid DES ciphertext or IV')
    return unpad(DES.new(key, DES.MODE_CBC, iv).decrypt(ciphertext))
