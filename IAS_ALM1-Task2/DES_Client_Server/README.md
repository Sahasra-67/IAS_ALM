# DES Client/Server File Transfer

Educational TCP client/server model using **PyCryptodome DES-CBC**. Both sides can send PDF, Word/Office, images, ZIPs and arbitrary binary files over the same connection.

## Install
```bat
py -m pip install pycryptodome
py -c "from Crypto.Cipher import DES; print('PyCryptodome DES OK')"
```

## Run
Terminal 1:
```bat
python server.py
```
Terminal 2:
```bat
python client.py
```

Both programs accept:
```text
send C:\Users\assah\Downloads\file.pdf
list
quit
```
The same `send` command works on either side. Received files go to `received/`.

Default DES key is `8bytekey`. Change it with `--key` on both programs; it must be exactly 8 UTF-8 bytes.

Example:
```bat
python server.py --port 5000 --key 8bytekey
python client.py --host 127.0.0.1 --port 5000 --key 8bytekey
```

Run the test:
```bat
python test_crypto.py
```

**Security warning:** DES is obsolete and has a 56-bit effective key. Use AES-GCM for real security. DES is included here because it was requested for an academic/demo implementation.
