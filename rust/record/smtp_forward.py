#!/usr/bin/env python3
"""Forward TCP connections from a fixed local port to the recorder's SMTP sink.

The Go hub's Shoutrrr SMTP URL requires the port in the URL, while rust-anything
binds its effect sink on an ephemeral port exported as SMTP_PORT. Starting this
forwarder on a fixed port lets recorded cases name that port in the URL.
"""
import os
import socket
import socketserver
import sys
import threading
import time


class ForwardHandler(socketserver.BaseRequestHandler):
    upstream_port = 0

    def handle(self):
        try:
            upstream = socket.create_connection(("127.0.0.1", self.upstream_port), timeout=5)
        except OSError:
            return

        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        thread = threading.Thread(target=pump, args=(self.request, upstream), daemon=True)
        thread.start()
        pump(upstream, self.request)
        thread.join(timeout=5)
        upstream.close()


class ForwardServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def parent_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def main():
    if len(sys.argv) < 4:
        print("usage: smtp_forward.py LISTEN_PORT UPSTREAM_PORT PARENT_PID", file=sys.stderr)
        return 2
    listen_port = int(sys.argv[1])
    ForwardHandler.upstream_port = int(sys.argv[2])
    parent_pid = int(sys.argv[3])
    server = ForwardServer(("127.0.0.1", listen_port), ForwardHandler)
    server.timeout = 0.25
    try:
        while parent_alive(parent_pid):
            server.handle_request()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
