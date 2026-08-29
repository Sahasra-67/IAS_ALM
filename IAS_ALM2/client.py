import socket
import struct
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

SERVER_IP = "127.0.0.1"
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

    ciphertext = cipher.encrypt(
        pad(plaintext, AES.block_size)
    )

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

        chunk = sock.recv(
            min(BUFFER_SIZE, size - len(data))
        )

        if not chunk:
            raise ConnectionError(
                "Connection closed unexpectedly."
            )

        data += chunk

    return data


def send_file(sock, filename):
    """
    Reads a text file, encrypts it, and sends it.
    """

    with open(filename, "rb") as file:
        plaintext = file.read()

    encrypted_data = encrypt_message(plaintext)

    # Display plaintext
    print("\n========== CLIENT: PLAINTEXT ==========")
    print(plaintext.decode("utf-8"))

    # Display ciphertext
    print("\n========== CLIENT: CIPHERTEXT ==========")
    print(encrypted_data.hex())

    # Send plaintext size
    send_all(
        sock,
        struct.pack("!Q", len(plaintext))
    )

    # Send ciphertext size
    send_all(
        sock,
        struct.pack("!Q", len(encrypted_data))
    )

    # Send encrypted data
    send_all(sock, encrypted_data)

    print("\nFile sent successfully.")
    print("Plaintext size :", len(plaintext), "bytes")
    print("Ciphertext size:", len(encrypted_data), "bytes")


def receive_file(sock):
    """
    Receives encrypted data from server and decrypts it.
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

    # Receive ciphertext
    encrypted_data = receive_exact(
        sock,
        ciphertext_size
    )

    plaintext = decrypt_message(encrypted_data)

    # Verify plaintext size
    if len(plaintext) != plaintext_size:
        raise ValueError("Plaintext size mismatch.")

    # Display plaintext
    print("\n========== CLIENT: RECEIVED PLAINTEXT ==========")
    print(plaintext.decode("utf-8"))

    # Display ciphertext
    print("\n========== CLIENT: RECEIVED CIPHERTEXT ==========")
    print(encrypted_data.hex())

    print("\nFile received successfully.")
    print("Plaintext size :", len(plaintext), "bytes")
    print("Ciphertext size:", len(encrypted_data), "bytes")


def main():

    client = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    print(f"Connecting to {SERVER_IP}:{PORT}...")

    client.connect(
        (SERVER_IP, PORT)
    )

    print("Connected to server.")

    try:

        # ------------------------------------------
        # CLIENT -> SERVER
        # ------------------------------------------

        print("\nSending 10 KB file to server...")
        send_file(client, "client_10kb.txt")

        # ------------------------------------------
        # SERVER -> CLIENT
        # ------------------------------------------

        print("\nWaiting for 5 KB file from server...")
        receive_file(client)

    except Exception as e:
        print("Error:", e)

    finally:
        client.close()


if __name__ == "__main__":
    main()