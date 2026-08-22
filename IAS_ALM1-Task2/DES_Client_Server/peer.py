import threading
from pathlib import Path
from protocol import send_file, receive_file

class Peer:
    def __init__(self,sock,key,role):
        self.sock=sock; self.key=key; self.role=role; self.stop=threading.Event(); self.send_lock=threading.Lock()
    def start(self): threading.Thread(target=self.reader,daemon=True).start()
    def reader(self):
        while not self.stop.is_set():
            try:
                with self.send_lock: pass
                dest,digest,size=receive_file(self.sock,'received',self.key)
                print(f'\n[RECEIVED] {dest} ({size} bytes)\nSHA-256: {digest}')
            except Exception as e:
                if not self.stop.is_set(): print(f'\n[RECEIVE ERROR] {e}')
                self.stop.set(); break
    def send(self,path):
        try:
            with self.send_lock: digest=send_file(self.sock,path,self.key)
            print(f'\n[SENT] {Path(path).name}\nSHA-256: {digest}')
        except Exception as e: print(f'[SEND ERROR] {e}')
    def close(self):
        self.stop.set()
        try:self.sock.shutdown(2)
        except OSError:pass
        self.sock.close()

def console(peer):
    peer.start(); print(f'{peer.role} ready. Commands: send <file>, list, quit')
    while not peer.stop.is_set():
        try: cmd=input(f'{peer.role}> ').strip()
        except (EOFError,KeyboardInterrupt): break
        if cmd=='quit': break
        if cmd.startswith('send '):
            p=cmd[5:].strip().strip('"')
            if Path(p).is_file(): peer.send(p)
            else: print('File not found:',p)
        elif cmd=='list':
            d=Path('received'); d.mkdir(exist_ok=True)
            for p in d.iterdir():
                if p.is_file() and not p.name.endswith('.sha256'): print(f'{p.name} ({p.stat().st_size} bytes)')
        else: print('Use: send <file> | list | quit')
    peer.close()
