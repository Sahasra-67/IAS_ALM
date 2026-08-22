import argparse,socket
from crypto_utils import key_bytes
from peer import Peer,console
p=argparse.ArgumentParser(); p.add_argument('--host',default='127.0.0.1'); p.add_argument('--port',type=int,default=5000); p.add_argument('--key',default='8bytekey')
a=p.parse_args(); key=key_bytes(a.key)
print(f'Connecting to {a.host}:{a.port}...')
with socket.socket() as s:
    s.connect((a.host,a.port)); console(Peer(s,key,'CLIENT'))
