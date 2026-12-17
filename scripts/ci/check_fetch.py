#!/usr/bin/env python3
"""Run the same HTTP/1.1 wire contract against built and installed clients."""
from __future__ import annotations

import argparse
import http.server
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading

from check_http_stream_upload import certificates


class Peer(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def setup(self):
        super().setup()
        self.connection.settimeout(10)
        with self.server.lock:
            self.server.connections += 1
            self.identity = self.server.connections

    def log_message(self, *args):
        pass

    def do_POST(self):
        if (self.path != '/echo' or self.headers.get('Content-Type') != 'application/octet-stream'
                or self.headers.get('Content-Length') != '3' or self.rfile.read(3) != b'a\0b'):
            self.send_error(400)
            return
        self.reply(b'a\0b')

    def do_GET(self):
        bodies = {'/ok?q=42': b'ok', '/ok': b'ok', '/missing': b'none', '/go': b'',
                  '/empty': b'', '/chunks': b'2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n',
                  '/large': b'123456789', '/bad': b'part', '/stall': b'',
                  '/partial': b'a', '/close': b'ok', '/': b"hello from Mira's HTTP server"}
        if self.path not in bodies:
            self.send_error(400)
            return
        self.reply(bodies[self.path])

    def reply(self, body):
        with self.server.lock:
            self.server.calls.append((self.path, self.identity))
        if self.headers.get('Host') != f'127.0.0.1:{self.server.server_port}':
            self.send_error(400)
            return
        self.send_response({'/missing': 404, '/go': 302, '/empty': 204}.get(self.path, 200))
        self.send_header('X-Connection', str(self.identity))
        if self.path == '/go':
            self.send_header('Location', '/ok')
        if self.path == '/chunks':
            self.send_header('Transfer-Encoding', 'chunked')
        elif self.path != '/empty':
            size = 7 if self.path in ('/bad', '/stall', '/partial') else len(body)
            self.send_header('Content-Length', str(size))
        if self.path == '/close':
            self.send_header('Connection', 'close')
        self.end_headers()
        if body:
            self.wfile.write(body)
        if self.path in ('/stall', '/partial'):
            self.server.finish.wait(10)
        if self.path in ('/stall', '/partial', '/bad', '/large', '/close'):
            self.close_connection = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('executable', type=Path)
    parser.add_argument('--tls', action='store_true')
    parser.add_argument('--example', action='store_true')
    parser.add_argument('--openssl', default='openssl')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(('127.0.0.1', 0), Peer) as server:
        server.lock = threading.Lock()
        server.calls = []
        server.connections = 0
        server.finish = threading.Event()
        command = [str(args.executable.resolve()), str(server.server_port)]
        if args.example:
            command[1] = f'http://127.0.0.1:{server.server_port}/'
        if args.tls:
            folder = Path(tmp)
            certificates(folder, args.openssl)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.set_alpn_protocols(['http/1.1'])
            ctx.load_cert_chain(folder / 'server.pem', folder / 'server.key')
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            command += [str(folder / 'ca.pem'), str(folder / 'unrelated.pem')]
        worker = threading.Thread(target=server.serve_forever, args=(0.05,))
        worker.start()
        try:
            result = subprocess.run(command, timeout=45, capture_output=True, text=True)
        finally:
            server.finish.set()
            server.shutdown()
            worker.join()
        if result.returncode != 0:
            raise RuntimeError(f'client exited {result.returncode}: {result.stdout} {result.stderr}; {server.calls}')
        if args.example:
            if result.stdout != "200 hello from Mira's HTTP server\n" or len(server.calls) != 1:
                raise AssertionError((result.stdout, server.calls))
        else:
            expected = ['/ok?q=42', '/ok', '/missing', '/go', '/empty', '/echo', '/chunks',
                        '/large', '/chunks', '/bad', '/stall', '/partial', '/ok', '/ok', '/ok', '/close']
            if [path for path, _ in server.calls] != expected:
                raise AssertionError(server.calls)
            ids = [identity for _, identity in server.calls]
            if len(set(ids[:8])) != 1 or len(set(ids[7:15])) != 8 or ids[14] != ids[15]:
                raise AssertionError(f'unexpected connection reuse: {server.calls}')
        print('PASS:', 'README' if args.example else 'HTTPS' if args.tls else 'HTTP',
              len(server.calls), 'requests;', server.connections, 'connections')


if __name__ == '__main__':
    main()
