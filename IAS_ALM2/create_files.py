def create_file(filename, size):
    text = (
        "AES Client Server Communication Example. "
        "This is human-readable sample text used for testing "
        "AES encryption and decryption with PyCryptodome. "
        "The client sends this data securely to the server. "
        "The server decrypts the ciphertext and displays the "
        "original plaintext. "
    )

    data = (text * ((size // len(text)) + 1))[:size]

    with open(filename, "w", encoding="ascii") as file:
        file.write(data)

    print(f"{filename} created: {len(data)} bytes")


create_file("client_10kb.txt", 10 * 1024)
create_file("server_5kb.txt", 5 * 1024)