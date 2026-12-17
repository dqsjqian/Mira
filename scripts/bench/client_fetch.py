#!/usr/bin/env python3
"""Compare two installed SDKs with the same compiler and independent loopback peer."""
import argparse
from pathlib import Path
import socketserver
import subprocess
import tempfile
import threading


class Peer(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(10)
        while True:
            line = self.rfile.readline(8192)
            if not line:
                break
            if line not in (b'GET /data HTTP/1.1\r\n', b'GET /cancel HTTP/1.1\r\n'):
                raise ValueError(line)
            while self.rfile.readline(8192) not in (b'\r\n', b''):
                pass
            if line.startswith(b'GET /cancel '):
                self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na')
                return
            self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n' + b'x' * 4096)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--baseline', required=True, type=Path)
    parser.add_argument('--candidate', required=True, type=Path)
    parser.add_argument('--rounds', default=3, type=int)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error('rounds must be positive')
    repo = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory() as tmp, socketserver.TCPServer(('127.0.0.1', 0), Peer) as server:
        root = Path(tmp)
        (root / 'CMakeLists.txt').write_text('''cmake_minimum_required(VERSION 3.21)
project(compare LANGUAGES CXX)
find_package(Mira REQUIRED CONFIG COMPONENTS client PATHS "${MIRA_TEST_SDK}" NO_DEFAULT_PATH)
add_executable(measure client_fetch.cpp)
target_link_libraries(measure PRIVATE Mira::client)
''', encoding='utf-8')
        (root / 'client_fetch.cpp').write_bytes((repo / 'bench/client_fetch.cpp').read_bytes())
        for name, prefix in [('old', args.baseline), ('new', args.candidate)]:
            build = root / name
            subprocess.run(['cmake', '-S', root, '-B', build, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
                            '-DMIRA_TEST_SDK=' + str(prefix.resolve(strict=True))], check=True)
            subprocess.run(['cmake', '--build', build], check=True)
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            cases = [('old', 'session'), ('new', 'session'), ('new', 'stream')]
            for index in range(args.rounds):
                print('round', index + 1, flush=True)
                for name, mode in cases:
                    subprocess.run([root / name / 'measure', mode, str(server.server_address[1])],
                                   check=True, timeout=120)
                cases = cases[1:] + cases[:1]
        finally:
            server.shutdown()
            worker.join()


if __name__ == '__main__':
    main()
