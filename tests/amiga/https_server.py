#!/usr/bin/env python3
# Riptide - the HTTPS servers for tests/amiga/run_fsuae_rtupdate_https.sh:
# a fake GitHub release API and download host, with a test CA of its own.
#
#   https_server.py DIR RELEASE_DIR BAD_DIR [ADDRESS]
#
# DIR gets the test CA (ca.pem, and ca.hash: its OpenSSL subject hash for
# AmiSSL:UserCerts/<hash>.0) and the server keys. RELEASE_DIR and BAD_DIR
# hold riptide-9.0.lha, SHA256SUMS and SHA256SUMS.sig (BAD_DIR's archive
# changed after signing). Listens on ADDRESS (default 127.0.0.1):
#   8443 rel.test      (test CA)   the API and redirects to 8444
#   8444 objects.test  (test CA)   the files
#   8446 rel.test      (a CA the Amiga doesn't know)
# The API answers in chunks (as GitHub's does), the files with a
# Content-Length. Writes DIR/ready when listening.
# SPDX-License-Identifier: GPL-2.0-only
import datetime, http.server, json, os, ssl, subprocess, sys, threading
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

D, GOOD, BAD = sys.argv[1], sys.argv[2], sys.argv[3]
ADDR = sys.argv[4] if len(sys.argv) > 4 else '127.0.0.1'
NAME = 'riptide-9.0.lha'


def make_ca(p):
    """a CA; valid from yesterday, so a clock a little behind still takes it"""
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Riptide test CA ' + p)])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
         .sign(k, hashes.SHA256()))
    open(os.path.join(D, p + '.pem'), 'wb').write(c.public_bytes(serialization.Encoding.PEM))
    CAS[p] = (c, k)


def make_cert(ca, name):
    cc, ck = CAS[ca]
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
         .issuer_name(cc.subject).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ck.public_key()), critical=False)
         .sign(ck, hashes.SHA256()))
    crt, key = (os.path.join(D, name + '-' + ca + x) for x in ('.pem', '.key'))
    open(crt, 'wb').write(c.public_bytes(serialization.Encoding.PEM))
    open(key, 'wb').write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return crt, key


CAS = {}
make_ca('ca')
make_ca('other')
# the OpenSSL subject hash, the file name AmiSSL:UserCerts wants
h = subprocess.run(['openssl', 'x509', '-hash', '-noout', '-in', os.path.join(D, 'ca.pem')],
                   check=True, capture_output=True, text=True).stdout.strip()
open(os.path.join(D, 'ca.hash'), 'w').write(h + '\n')


def release(tag, where):
    base = 'https://rel.test:8443/dl/%s/' % where
    return json.dumps({
        'url': 'https://rel.test:8443/api', 'tag_name': tag, 'name': 'Riptide ' + tag, 'draft': False,
        'author': {'login': 'test', 'id': 1},
        'assets': [{'name': n, 'size': 1, 'uploader': {'name': 'x'}, 'browser_download_url': base + n}
                   for n in (NAME.replace('.lha', '.hdf'), 'SHA256SUMS.sig', NAME, 'SHA256SUMS')],
        'body': 'Test release with "quotes" and [brackets].\n' + 'x' * 5000,
    }).encode()


API = {
    '/api/new': release('v9.0', 'good'),
    '/api/bad': release('v9.0', 'bad'),
    '/api/same': release('v0.43', 'good'),
    '/api/old': release('v0.40', 'good'),
}
log = open(os.path.join(D, 'requests.log'), 'a')


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *a):
        log.write('%s %s %s\n' % (self.server.server_port, self.headers.get('Host'), fmt % a))
        log.flush()

    def send(self, code, body=b'', headers=(), chunked=False):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header('Connection', 'close')
        if chunked:
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            for i in range(0, len(body), 1000):
                c = body[i:i + 1000]
                self.wfile.write(b'%x;x=y\r\n%s\r\n' % (len(c), c))
            self.wfile.write(b'0\r\n\r\n')
        else:
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_GET(self):
        p, port = self.path, self.server.server_port
        ua = self.headers.get('User-Agent', '')
        if not ua.startswith('Riptide-rtupdate/'):
            return self.send(403, b'no user agent')
        if port in (8443, 8446):
            if p in API:
                return self.send(200, API[p], [('Content-Type', 'application/json')], chunked=True)
            if p == '/api/http':
                return self.send(301, b'moved', [('Location', 'http://rel.test:8443/api/new')])
            if p == '/api/loop':
                return self.send(302, b'', [('Location', '/api/loop')])
            if p.startswith('/dl/'):
                return self.send(302, b'<html>redirecting</html>',
                                 [('Location', 'https://objects.test:8444/' + p[4:] + '?X-Sig=abc%20def')])
            return self.send(404, b'{"message": "Not Found"}')
        if port == 8444:
            parts = p.split('?')[0].split('/')
            if len(parts) == 3 and parts[1] in ('good', 'bad') and parts[2] in (NAME, 'SHA256SUMS', 'SHA256SUMS.sig'):
                f = os.path.join(GOOD if parts[1] == 'good' else BAD, parts[2])
                return self.send(200, open(f, 'rb').read(), [('Content-Type', 'application/octet-stream')])
            return self.send(404, b'no')


class S(http.server.ThreadingHTTPServer):
    daemon_threads = True


def serve(port, ca, name):
    crt, key = make_cert(ca, name)
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    c.load_cert_chain(crt, key)
    s = S((ADDR, port), H)
    s.socket = c.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()


serve(8443, 'ca', 'rel.test')
serve(8444, 'ca', 'objects.test')
serve(8446, 'other', 'rel.test')
open(os.path.join(D, 'ready'), 'w').write('ok\n')
threading.Event().wait()
