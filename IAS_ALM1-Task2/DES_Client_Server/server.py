import argparse,socket
from crypto_utils import key_bytes
from peer import Peer,console
p=argparse.ArgumentParser(); p.add_argument('--host',default='0.0.0.0'); p.add_argument('--port',type=int,default=5000); p.add_argument('--key',default='8bytekey')
a=p.parse_args(); key=key_bytes(a.key)
with socket.socket() as s:
    s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((a.host,a.port)); s.listen(1)
    print(f'Listening on {a.host}:{a.port}'); conn,addr=s.accept(); print('Connected:',addr)
    console(Peer(conn,key,'SERVER'))
