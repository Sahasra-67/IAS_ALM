import socket

HOST = "0.0.0.0"
PORT = 5000


# ============================================================
# CAESAR CIPHER
# ============================================================

def caesar_encrypt(text, key):
    result = ""

    for ch in text:
        if ch.isupper():
            result += chr((ord(ch) - ord('A') + key) % 26 + ord('A'))
        elif ch.islower():
            result += chr((ord(ch) - ord('a') + key) % 26 + ord('a'))
        else:
            result += ch

    return result


def caesar_decrypt(text, key):
    return caesar_encrypt(text, -key)


# ============================================================
# PLAYFAIR CIPHER
# ============================================================

def create_playfair_matrix(key):
    key = ''.join(c for c in key.upper() if c.isalpha())
    key = key.replace("J", "I")

    alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"

    chars = []

    for c in key + alphabet:
        if c not in chars:
            chars.append(c)

    return [chars[i:i + 5] for i in range(0, 25, 5)]


def playfair_position(matrix, char):
    for r in range(5):
        for c in range(5):
            if matrix[r][c] == char:
                return r, c
    return None


def prepare_playfair_text(text):
    text = ''.join(c for c in text.upper() if c.isalpha())
    text = text.replace("J", "I")

    result = ""
    i = 0

    while i < len(text):
        a = text[i]

        if i + 1 < len(text):
            b = text[i + 1]

            if a == b:
                result += a + "X"
                i += 1
            else:
                result += a + b
                i += 2
        else:
            result += a + "X"
            i += 1

    return result


def playfair_encrypt(text, key):
    matrix = create_playfair_matrix(key)
    text = prepare_playfair_text(text)

    result = ""

    for i in range(0, len(text), 2):
        a = text[i]
        b = text[i + 1]

        r1, c1 = playfair_position(matrix, a)
        r2, c2 = playfair_position(matrix, b)

        if r1 == r2:
            result += matrix[r1][(c1 + 1) % 5]
            result += matrix[r2][(c2 + 1) % 5]

        elif c1 == c2:
            result += matrix[(r1 + 1) % 5][c1]
            result += matrix[(r2 + 1) % 5][c2]

        else:
            result += matrix[r1][c2]
            result += matrix[r2][c1]

    return result


def playfair_decrypt(text, key):
    matrix = create_playfair_matrix(key)
    result = ""

    text = ''.join(c for c in text.upper() if c.isalpha())

    for i in range(0, len(text), 2):
        a = text[i]
        b = text[i + 1]

        r1, c1 = playfair_position(matrix, a)
        r2, c2 = playfair_position(matrix, b)

        if r1 == r2:
            result += matrix[r1][(c1 - 1) % 5]
            result += matrix[r2][(c2 - 1) % 5]

        elif c1 == c2:
            result += matrix[(r1 - 1) % 5][c1]
            result += matrix[(r2 - 1) % 5][c2]

        else:
            result += matrix[r1][c2]
            result += matrix[r2][c1]

    return result


# ============================================================
# SIMPLE DES (SDES)
# ============================================================

P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
P8 = [6, 3, 7, 4, 8, 5, 10, 9]
P4 = [2, 4, 3, 1]
IP = [2, 6, 3, 1, 4, 8, 5, 7]
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]
EP = [4, 1, 2, 3, 2, 3, 4, 1]

S0 = [
    [1, 0, 3, 2],
    [3, 2, 1, 0],
    [0, 2, 1, 3],
    [3, 1, 3, 2]
]

S1 = [
    [0, 1, 2, 3],
    [2, 0, 1, 3],
    [3, 0, 1, 0],
    [2, 1, 0, 3]
]


def permute(bits, table):
    return ''.join(bits[i - 1] for i in table)


def left_shift(bits, count):
    return bits[count:] + bits[:count]


def generate_keys(key):
    p10 = permute(key, P10)

    left = p10[:5]
    right = p10[5:]

    left = left_shift(left, 1)
    right = left_shift(right, 1)

    k1 = permute(left + right, P8)

    left = left_shift(left, 2)
    right = left_shift(right, 2)

    k2 = permute(left + right, P8)

    return k1, k2


def sbox_lookup(bits, sbox):
    row = int(bits[0] + bits[3], 2)
    col = int(bits[1] + bits[2], 2)

    return format(sbox[row][col], "02b")


def fk(bits, key):
    left = bits[:4]
    right = bits[4:]

    expanded = permute(right, EP)

    xor_result = ''.join(
        '1' if expanded[i] != key[i] else '0'
        for i in range(8)
    )

    left4 = xor_result[:4]
    right4 = xor_result[4:]

    sbox_output = sbox_lookup(left4, S0) + sbox_lookup(right4, S1)

    p4 = permute(sbox_output, P4)

    new_left = ''.join(
        '1' if left[i] != p4[i] else '0'
        for i in range(4)
    )

    return new_left + right


def sdes_encrypt_byte(byte, key):
    k1, k2 = generate_keys(key)

    bits = format(byte, "08b")
    bits = permute(bits, IP)

    bits = fk(bits, k1)
    bits = bits[4:] + bits[:4]
    bits = fk(bits, k2)

    bits = permute(bits, IP_INV)

    return int(bits, 2)


def sdes_decrypt_byte(byte, key):
    k1, k2 = generate_keys(key)

    bits = format(byte, "08b")
    bits = permute(bits, IP)

    bits = fk(bits, k2)
    bits = bits[4:] + bits[:4]
    bits = fk(bits, k1)

    bits = permute(bits, IP_INV)

    return int(bits, 2)


def sdes_encrypt(data, key):
    return bytes(sdes_encrypt_byte(b, key) for b in data)


def sdes_decrypt(data, key):
    return bytes(sdes_decrypt_byte(b, key) for b in data)


# ============================================================
# RECEIVE / SEND HELPERS
# ============================================================

def receive_data(conn):
    size_data = conn.recv(8)

    if not size_data:
        return b""

    size = int.from_bytes(size_data, "big")

    data = b""

    while len(data) < size:
        packet = conn.recv(min(4096, size - len(data)))

        if not packet:
            break

        data += packet

    return data


def send_data(conn, data):
    conn.sendall(len(data).to_bytes(8, "big"))
    conn.sendall(data)


# ============================================================
# SERVER
# ============================================================

def main():

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    server.bind((HOST, PORT))
    server.listen(1)

    print("=" * 60)
    print("SERVER STARTED")
    print("Waiting for client...")
    print("=" * 60)

    conn, address = server.accept()

    print("Client connected:", address)

    try:

        # Receive algorithm
        algorithm = int(receive_data(conn).decode())

        print("\nSelected Algorithm:", algorithm)

        # Receive key
        key = receive_data(conn).decode()

        print("Key:", key)

        # ----------------------------------------------------
        # CLIENT -> SERVER MESSAGE
        # ----------------------------------------------------

        encrypted_message = receive_data(conn).decode()

        print("\nCLIENT -> SERVER")
        print("-" * 60)

        print("Ciphertext received:")
        print(encrypted_message)

        if algorithm == 1:

            decrypted = caesar_decrypt(
                encrypted_message,
                int(key)
            )

        elif algorithm == 2:

            decrypted = playfair_decrypt(
                encrypted_message,
                key
            )

        elif algorithm == 3:

            encrypted_bytes = bytes.fromhex(encrypted_message)

            decrypted_bytes = sdes_decrypt(
                encrypted_bytes,
                key
            )

            decrypted = decrypted_bytes.decode()

        else:
            decrypted = "Invalid algorithm"

        print("\nDecrypted plaintext:")
        print(decrypted)

        # ----------------------------------------------------
        # SERVER -> CLIENT
        # ----------------------------------------------------

        server_message = input(
            "\nEnter message to send to client: "
        )

        if algorithm == 1:

            server_cipher = caesar_encrypt(
                server_message,
                int(key)
            )

            server_plain = caesar_decrypt(
                server_cipher,
                int(key)
            )

        elif algorithm == 2:

            server_cipher = playfair_encrypt(
                server_message,
                key
            )

            server_plain = playfair_decrypt(
                server_cipher,
                key
            )

        else:

            server_cipher_bytes = sdes_encrypt(
                server_message.encode(),
                key
            )

            server_cipher = server_cipher_bytes.hex()

            server_plain = sdes_decrypt(
                server_cipher_bytes,
                key
            ).decode()

        print("\nSERVER -> CLIENT")
        print("-" * 60)
        print("Ciphertext:", server_cipher)
        print("Plaintext:", server_plain)

        send_data(conn, server_cipher.encode())

    finally:
        conn.close()
        server.close()

        print("\nServer closed.")


if __name__ == "__main__":
    main()