"""
A SOCKS5 proxy that plays the internet behind it, and remembers what it was asked to connect to.

Nothing is sent on: DNS, HTTP, SSH and SMTP are answered here, for hosts that do not exist anywhere else.
"""

import socketserver
import threading

IP_ADDRESS = '192.0.2.10'
MAIL_SERVER = 'mail.osint-target.example'


class Handler(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        # RFC 1928: version, the methods of the client
        _version, count = self.rfile.read(2)
        methods = self.rfile.read(count)
        if self.server.credentials:
            assert 2 in methods, "the client did not offer to send the user and password"
            self.wfile.write(b'\x05\x02')
            self.rfile.read(1)
            user = self.rfile.read(self.rfile.read(1)[0]).decode()
            password = self.rfile.read(self.rfile.read(1)[0]).decode()
            self.wfile.write(b'\x01\x00' if (user, password) == self.server.credentials else b'\x01\x01')
        else:
            self.wfile.write(b'\x05\x00')
        # Connect to an IPv4 address (1) or to a name, that the proxy looks up (3)
        _version, _connect, _reserved, kind = self.rfile.read(4)
        if kind == 3:
            host = self.rfile.read(self.rfile.read(1)[0]).decode()
        else:
            host = '.'.join(str(byte) for byte in self.rfile.read(4))
        port = int.from_bytes(self.rfile.read(2), 'big')
        self.server.connections.append((host, port))
        self.wfile.write(b'\x05\x00\x00\x01' + bytes(6))
        answer = {53: self.dns, 80: self.http, 22: self.ssh, 25: self.smtp, 587: self.smtp}.get(port)
        if answer:
            answer()

    def dns(self):
        import dns.message
        import dns.rdatatype
        import dns.rrset

        records = {'A': IP_ADDRESS, 'MX': f'10 {MAIL_SERVER}.', 'PTR': 'ptr.osint-target.example.'}
        query = dns.message.from_wire(self.rfile.read(int.from_bytes(self.rfile.read(2), 'big')))
        question = query.question[0]
        rtype = dns.rdatatype.to_text(question.rdtype)
        self.server.lookups.append((str(question.name).rstrip('.'), rtype))
        response = dns.message.make_response(query)
        if rtype in records:
            response.answer.append(dns.rrset.from_text(question.name, 60, 'IN', rtype, records[rtype]))
        wire = response.to_wire()
        self.wfile.write(len(wire).to_bytes(2, 'big') + wire)

    def http(self):
        while self.rfile.readline().strip():
            pass
        self.wfile.write(b'HTTP/1.1 200 OK\r\nServer: behind-the-proxy\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok')

    def ssh(self):
        self.wfile.write(b'SSH-2.0-SshBehindTheProxy\r\n')

    def smtp(self):
        self.wfile.write(b'220 smtp-behind-the-proxy ESMTP\r\n')
        self.rfile.readline()
        self.wfile.write(b'250 smtp-behind-the-proxy\r\n')


class FakeSocks5(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, credentials=None):
        super().__init__(('127.0.0.1', 0), Handler)
        self.credentials = credentials
        self.port = self.server_address[1]
        # (host, port) of each connection, (name, type) of each DNS lookup
        self.connections = []
        self.lookups = []

    def handle_error(self, request, client_address):
        # A client that hangs up
        pass

    def __enter__(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *args):
        self.shutdown()
        self.server_close()
