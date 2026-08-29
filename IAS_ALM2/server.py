import socket
import struct
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

HOST = "0.0.0.0"
PORT = 5000

# AES-256 key: must be the same on client and server
KEY = b"0123456789ABCDEF0123456789ABCDEF"

BUFFER_SIZE = 4096


def encrypt_message(plaintext):
    """
    AES-256-CBC encryption.
    Returns: IV + ciphertext
    """
    iv = get_random_bytes(AES.block_size)

    cipher = AES.new(KEY, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))

    return iv + ciphertext


def decrypt_message(data):
    """
    Decrypts IV + ciphertext.
    """
    iv = data[:AES.block_size]
    ciphertext = data[AES.block_size:]

    cipher = AES.new(KEY, AES.MODE_CBC, iv)
    plaintext = unpad(
        cipher.decrypt(ciphertext),
        AES.block_size
    )

    return plaintext


def send_all(sock, data):
    """
    Sends all bytes reliably.
    """
    sock.sendall(data)


def receive_exact(sock, size):
    """
    Receives exactly 'size' bytes.
    """
    data = b""

    while len(data) < size:
        chunk = sock.recv(min(BUFFER_SIZE, size - len(data)))

        if not chunk:
            raise ConnectionError("Connection closed unexpectedly.")

        data += chunk

    return data


def send_file(sock, filename):
    """
    Reads a text file, encrypts it, and sends:
        1. plaintext length
        2. encrypted data length
        3. encrypted data
    """

    with open(filename, "rb") as file:
        plaintext = file.read()

    encrypted_data = encrypt_message(plaintext)

    # Display plaintext
    print("\n========== SERVER: PLAINTEXT ==========")
    print(plaintext.decode("utf-8"))

    # Display ciphertext
    print("\n========== SERVER: CIPHERTEXT ==========")
    print(encrypted_data.hex())

    # Send plaintext size
    send_all(sock, struct.pack("!Q", len(plaintext)))

    # Send ciphertext size
    send_all(sock, struct.pack("!Q", len(encrypted_data)))

    # Send ciphertext
    send_all(sock, encrypted_data)

    print("\nFile sent successfully.")
    print("Plaintext size :", len(plaintext), "bytes")
    print("Ciphertext size:", len(encrypted_data), "bytes")


def receive_file(sock):
    """
    Receives encrypted file data and decrypts it.
    """

    # Receive plaintext size
    plaintext_size = struct.unpack(
        "!Q",
        receive_exact(sock, 8)
    )[0]

    # Receive ciphertext size
    ciphertext_size = struct.unpack(
        "!Q",
        receive_exact(sock, 8)
    )[0]

    # Receive encrypted data
    encrypted_data = receive_exact(sock, ciphertext_size)

    plaintext = decrypt_message(encrypted_data)

    # Verify size
    if len(plaintext) != plaintext_size:
        raise ValueError("Plaintext size mismatch.")

    # Display plaintext
    print("\n========== SERVER: RECEIVED PLAINTEXT ==========")
    print(plaintext.decode("utf-8"))

    # Display ciphertext
    print("\n========== SERVER: RECEIVED CIPHERTEXT ==========")
    print(encrypted_data.hex())

    print("\nFile received successfully.")
    print("Plaintext size :", len(plaintext), "bytes")
    print("Ciphertext size:", len(encrypted_data), "bytes")


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    server.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1
    )

    server.bind((HOST, PORT))
    server.listen(1)

    print(f"Server listening on {HOST}:{PORT}...")

    conn, address = server.accept()

    print(f"Connected by {address}")

    try:
        # ------------------------------------------
        # CLIENT -> SERVER
        # ------------------------------------------
        print("\nWaiting for 10 KB file from client...")
        receive_file(conn)

        # ------------------------------------------
        # SERVER -> CLIENT
        # ------------------------------------------
        print("\nSending 5 KB file to client...")
        send_file(conn, "server_5kb.txt")

    except Exception as e:
        print("Error:", e)

    finally:
        conn.close()
        server.close()


if __name__ == "__main__":
    main()