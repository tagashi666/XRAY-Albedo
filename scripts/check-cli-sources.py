"""Linux loopback tests for run -dump. Requires Python 3.10+ and OpenSSL."""
import argparse
from contextlib import contextmanager
import gzip
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import socketserver
import ssl
import subprocess
import tempfile
import threading

from importlib.util import module_from_spec, spec_from_file_location

SPEC = spec_from_file_location("oracle", Path(__file__).with_name("check-cli-oracle.py"))
oracle = module_from_spec(SPEC)
SPEC.loader.exec_module(oracle)
CONFIG = b'{"outbounds":[{"protocol":"freedom","tag":"direct"}]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/redirect.json":
            self.send_response(302)
            self.send_header("Location", "/gzip.json")
            self.end_headers()
            return
        if path == "/bad.json":
            self.send_error(403)
            return
        self.send_response(200)
        body = CONFIG
        if path == "/gzip.json":
            self.send_header("Content-Encoding", "gzip")
            body = gzip.compress(body)
        elif path == "/comments.json":
            body = b"// comment\n" + body
        elif path == "/big.json":
            self.send_header("Content-Length", str(17 * 1024 * 1024))
            self.end_headers()
            return
        elif path == "/bomb.json":
            self.send_header("Content-Encoding", "gzip")
            body = gzip.compress(b" " * (17 * 1024 * 1024) + CONFIG)
        elif path == "/config.yaml":
            body = b"outbounds:\n  - protocol: freedom\n    tag: direct\n"
        elif path not in ("/", "/config.json"):
            body = b"invalid"
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def serve(server, tls=None):
    with server:
        if tls:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            worker.join()


def certificates(root):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=Fixture CA", "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
            "-keyout", "server.key", "-out", "server.csr")
    (root / "ext").write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", "server.pem", "-days", "1", "-extfile", "ext")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(root / "server.pem", root / "server.key")
    return ctx


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("candidate", type=Path)
    opts = parser.parse_args()
    go, rust = opts.reference.resolve(), opts.candidate.resolve()
    if not oracle.run(go, ["version"])[1].startswith(oracle.REVISION):
        parser.error("wrong reference version")
    count = 0

    def check(url, reject=False, local=False, strict=False):
        nonlocal count
        env = dict(os.environ, NO_PROXY="*", no_proxy="*", XRAY_JSON_STRICT=str(strict).lower())
        for key in ("xray.json.strict", "xray.location.confdir", "XRAY_LOCATION_CONFDIR"):
            env.pop(key, None)
        outputs = []
        for exe in ([rust] if local else [go, rust]):
            result = subprocess.run([exe, "run", "-dump", "-c", url], env=env,
                                    capture_output=True, timeout=12, stdin=subprocess.DEVNULL)
            if result.returncode != (23 if reject else 0):
                raise RuntimeError((exe, url, result.returncode, result.stdout[:300], result.stderr[:300]))
            if exe == rust and b"test-secret" in result.stderr + result.stdout:
                raise RuntimeError("query disclosed")
            if not reject and b"direct" not in result.stdout:
                raise RuntimeError((exe, url, result.stdout))
            output = result.stdout
            if exe == go and url.startswith("http+unix://"):
                warning, _, output = output.partition(b"\n")
                if b'"http+unix://" prefix is deprecated' not in warning:
                    raise RuntimeError(warning)
            outputs.append(output)
        if not reject and outputs[0] != outputs[-1]:
            raise RuntimeError((url, outputs))
        count += 1

    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        with serve(HTTPServer(("127.0.0.1", 0), Handler)) as (_, port):
            base = f"http://127.0.0.1:{port}"
            for path in ["config.json", "config.yaml", "gzip.json", "redirect.json", "comments.json"]:
                check(f"{base}/{path}")
            check(base + "/comments.json", reject=True, strict=True)
            check(base + "/bad.json", reject=True)
            for path in ("bad", "big", "bomb"):
                check(f"{base}/{path}.json?token=test-secret", reject=True, local=True)
        with serve(HTTPServer(("127.0.0.1", 0), Handler), certificates(root)) as (_, port):
            url = f"https://127.0.0.1:{port}/config.json"
            check(url, reject=True)
            os.environ["SSL_CERT_FILE"] = str(root / "ca.pem")
            check(url)
        path = str(root / "config.sock")
        with serve(socketserver.UnixStreamServer(path, Handler)):
            check(path + ":/config.json")
            check("http+unix://" + path + "/config.json")
            check(path, local=True)
        name = f"albedo-{os.getpid()}"
        for prefix, address in [("@", b"\0" + name.encode()), ("@@", (b"\0" + name.encode()).ljust(108, b"\0"))]:
            with serve(socketserver.UnixStreamServer(address, Handler)):
                check(prefix + name + ":/config.json")
    print(f"{count} source checks passed")


if __name__ == "__main__":
    main()
