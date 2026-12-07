#!/usr/bin/env python3
"""Optional line client for the FAULT LINE module. No solving logic."""
import socket
import sys


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 1337
    sock = socket.create_connection((host, port))
    sock.settimeout(0.2)
    try:
        while True:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                sys.stdout.write(chunk.decode("utf-8", "replace"))
                sys.stdout.flush()
            except socket.timeout:
                break
        while True:
            line = input()
            sock.sendall((line + "\n").encode())
            sock.settimeout(0.4)
            while True:
                try:
                    chunk = sock.recv(4096)
                    if not chunk:
                        return
                    sys.stdout.write(chunk.decode("utf-8", "replace"))
                    sys.stdout.flush()
                except socket.timeout:
                    break
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        sock.close()


if __name__ == "__main__":
    main()
