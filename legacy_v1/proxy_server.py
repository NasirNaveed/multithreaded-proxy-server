import socket
import threading
import requests

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 8080
BUFFER_SIZE = 4096

client_counter = 0
lock = threading.Lock()

def fetch_website(url):
    response = requests.get(url, timeout=10)
    return response.text.encode()

def handle_client(client_socket, client_address, client_id):
    ip, port = client_address
    print(f"[Client-{client_id} CONNECTED] IP: {ip} | Port: {port}")
    try:
        while True:
            url = client_socket.recv(BUFFER_SIZE).decode().strip()
            if not url or url.lower() == "exit":
                break

            print(f"[Client-{client_id} REQUEST] {url}")

            data = fetch_website(url)

            # 🔹 send length first (10 bytes header)
            length_header = f"{len(data):<10}".encode()
            client_socket.sendall(length_header)
            client_socket.sendall(data)

    except Exception as e:
        print(f"[Client-{client_id} ERROR] {e}")

    client_socket.close()
    print(f"[Client-{client_id} DISCONNECTED]")

def start_proxy_server():
    global client_counter
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind((SERVER_HOST, SERVER_PORT))
    server_socket.listen(10)

    # 🔹 IMPORTANT: timeout set
    server_socket.settimeout(1.0)

    print(f"[SERVER RUNNING] {SERVER_HOST}:{SERVER_PORT}")
    print("Press CTRL + C to stop server")

    try:
        while True:
            try:
                client_socket, addr = server_socket.accept()
            except socket.timeout:
                continue   # loop again, Ctrl+C check

            with lock:
                client_counter += 1
                cid = client_counter

            threading.Thread(
                target=handle_client,
                args=(client_socket, addr, cid),
                daemon=True
            ).start()

    except KeyboardInterrupt:
        print("\n[SERVER STOPPED] Ctrl+C pressed")

    finally:
        server_socket.close()


if __name__ == "__main__":
    start_proxy_server()
