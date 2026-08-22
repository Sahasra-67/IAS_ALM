from Crypto.Cipher import DES
from crypto_utils import key_bytes,pad,unpad
k=bytes.fromhex('133457799BBCDFF1'); p=bytes.fromhex('0123456789ABCDEF'); expected=bytes.fromhex('85E813540F0AB405')
assert DES.new(k,DES.MODE_ECB).encrypt(p)==expected
key=key_bytes('8bytekey'); iv=b'12345678'; msg=b'PDF\0WORD\xffbinary'
c=DES.new(key,DES.MODE_CBC,iv).encrypt(pad(msg)); assert unpad(DES.new(key,DES.MODE_CBC,iv).decrypt(c))==msg
print('All DES tests passed.')
