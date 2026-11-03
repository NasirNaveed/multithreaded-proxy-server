import socket

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 8080
BUFFER_SIZE = 4096

def generate_filename(url):
    return url.replace("http://", "").replace("https://", "").replace("/", "_") + ".html"

def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Connection lost")
        data += chunk
    return data

def start_client():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((SERVER_HOST, SERVER_PORT))
    print("[CONNECTED] Multiple URLs supported")

    while True:
        url = input("Enter URL (or 'exit'): ").strip()
        sock.sendall(url.encode())

        if url.lower() == "exit":
            break

        # 🔹 receive length header
        header = recv_exact(sock, 10)
        length = int(header.decode().strip())

        # 🔹 receive exact data
        html_data = recv_exact(sock, length)

        filename = generate_filename(url)
        with open(filename, "wb") as f:
            f.write(html_data)

        print(f"[SAVED] {filename}")

    sock.close()
    print("[DISCONNECTED]")

if __name__ == "__main__":
    start_client()
