"""Error replies must arrive even when the client still has data in flight.

Closing a socket that has unread data resets the connection, and the client
can lose our reply (seen on Windows as WinError 10054).
"""
import socket
import threading
import time
import unittest

from mtproxy.proxy import ProxyServer


class ErrorReplyTests(unittest.TestCase):
    def setUp(self):
        self.proxy = ProxyServer("127.0.0.1", 0, allow_private=True, timeout=2.0)
        self.proxy.start()
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
        self.addCleanup(self.proxy.shutdown)

    def test_501_arrives_even_if_the_body_comes_late(self):
        head = (b"POST http://127.0.0.1:9/ HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n")
        with socket.create_connection(("127.0.0.1", self.proxy.port),
                                      timeout=5) as sock:
            sock.sendall(head)
            time.sleep(0.3)
            sock.sendall(b"5\r\nhello\r\n0\r\n\r\n")
            self.assertTrue(sock.recv(4096).startswith(b"HTTP/1.1 501"))


if __name__ == "__main__":
    unittest.main()