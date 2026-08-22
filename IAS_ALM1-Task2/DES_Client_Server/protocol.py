import json, struct, hashlib
from pathlib import Path
from crypto_utils import encrypt_file, decrypt_bytes, key_bytes

MAX = 1024 * 1024

def send_all(sock, data):
    sock.sendall(data)

def recv_exact(sock, n):
    chunks=[]
    while n:
        b=sock.recv(min(1024*1024,n))
        if not b: raise ConnectionError('Peer disconnected')
        chunks.append(b); n-=len(b)
    return b''.join(chunks)

def send_json(sock, obj):
    b=json.dumps(obj,separators=(',',':')).encode()
    if len(b)>MAX: raise ValueError('Header too large')
    send_all(sock, struct.pack('!I',len(b))+b)

def recv_json(sock):
    n=struct.unpack('!I',recv_exact(sock,4))[0]
    if n<=0 or n>MAX: raise ValueError('Invalid header length')
    return json.loads(recv_exact(sock,n).decode())

def send_file(sock, path, key):
    path=Path(path)
    if not path.is_file(): raise FileNotFoundError(path)
    iv,ciphertext=encrypt_file(path,key)
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    send_json(sock, {'type':'FILE','name':path.name,'size':path.stat().st_size,
                     'cipher_size':len(ciphertext),'iv':iv.hex()})
    send_all(sock,ciphertext)
    send_json(sock, {'type':'END','sha256':digest})
    return digest

def receive_file(sock, outdir, key):
    h=recv_json(sock)
    if h.get('type')!='FILE': raise ValueError('Expected FILE message')
    name=Path(str(h.get('name',''))).name
    if not name or name in ('.','..'): raise ValueError('Invalid filename')
    size=int(h['size']); csize=int(h['cipher_size']); iv=bytes.fromhex(h['iv'])
    if size<0 or csize<8 or csize%8 or len(iv)!=8: raise ValueError('Invalid metadata')
    ciphertext=recv_exact(sock,csize)
    plaintext=decrypt_bytes(ciphertext,key,iv)
    if len(plaintext)!=size: raise ValueError(f'Size mismatch: expected {size}, got {len(plaintext)}')
    end=recv_json(sock)
    digest=hashlib.sha256(plaintext).hexdigest()
    if end.get('type')!='END' or end.get('sha256')!=digest:
        raise ValueError('SHA-256 integrity check failed')
    out=Path(outdir); out.mkdir(parents=True,exist_ok=True)
    dest=out/name; i=1
    while dest.exists():
        dest=out/f'{Path(name).stem}_{i}{Path(name).suffix}'; i+=1
    dest.write_bytes(plaintext)
    (dest.parent/(dest.name+'.sha256')).write_text(digest+'  '+dest.name+'\n')
    return dest,digest,len(plaintext)
