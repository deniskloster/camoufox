"""What the browser does with a 200 the server resets with NO_ERROR after its headers: a measurement, no verdict.

Uses the guard's server and pages. Each case posts the guard's form from a page of its own and prints where the page
ended: the document it shows (an error page is about:neterror), how the POST failed, and the text it holds.

    CAMOUFOX_EXECUTABLE_PATH=... python .github/engine-check/probe.py
"""

import importlib.util
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import http.server
from pathlib import Path

PATCHES = Path(__file__).resolve().parents[2] / "browser" / "tests" / "playwright" / "patches"
sys.path.insert(0, str(PATCHES))
spec = importlib.util.spec_from_file_location("guard", PATCHES / "http2-reset-after-headers.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

OK = b"\x88"  # :status 200, the static table's entry
HTML = g.literal(b"content-type", b"text/html")
LENGTH = g.literal(b"content-length", b"100")
GZIP = g.literal(b"content-encoding", b"gzip")
RESET = (g.RST_STREAM, 0, struct.pack(">I", g.NO_ERROR))

CASES = {
    "200, no length, RST_STREAM(NO_ERROR)": [(g.HEADERS, g.END_HEADERS, OK + HTML), RESET],
    "200, content-length 100, RST_STREAM(NO_ERROR)": [(g.HEADERS, g.END_HEADERS, OK + HTML + LENGTH), RESET],
    "200, content-length 100, gzip, RST_STREAM(NO_ERROR)": [(g.HEADERS, g.END_HEADERS, OK + HTML + LENGTH + GZIP), RESET],
    "200, content-length 100, 10 bytes of DATA, RST_STREAM(NO_ERROR)": [
        (g.HEADERS, g.END_HEADERS, OK + HTML + LENGTH), (g.DATA, 0, b"<p>ten</p>"), RESET],
    "200, content-length 100, RST_STREAM(CANCEL)": [
        (g.HEADERS, g.END_HEADERS, OK + HTML + LENGTH), (g.RST_STREAM, 0, struct.pack(">I", g.CANCEL))],
    # The same headers with the stream ended as HTTP/2 ends it: what the reset cases are to be compared with.
    "200, no length, END_STREAM": [(g.HEADERS, g.END_HEADERS | g.END_STREAM, OK + HTML)],
    "200, content-length 100, END_STREAM": [(g.HEADERS, g.END_HEADERS | g.END_STREAM, OK + HTML + LENGTH)],
    "200, content-length 100, gzip, END_STREAM": [(g.HEADERS, g.END_HEADERS | g.END_STREAM, OK + HTML + LENGTH + GZIP)],
    "200, content-length 100, empty DATA with END_STREAM": [
        (g.HEADERS, g.END_HEADERS, OK + HTML + LENGTH), (g.DATA, g.END_STREAM, b"")],
    "200, content-length 100, 10 bytes of DATA with END_STREAM": [
        (g.HEADERS, g.END_HEADERS, OK + HTML + LENGTH), (g.DATA, g.END_STREAM, b"<p>ten</p>")],
}


def main():
    from camoufox.sync_api import Camoufox

    tmp = Path(tempfile.mkdtemp())
    key, cert = tmp / "key.pem", tmp / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(cert), "-days", "1", "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.set_alpn_protocols(["h2"])
    pages = http.server.ThreadingHTTPServer(("127.0.0.1", 0), g.Pages)
    threading.Thread(target=pages.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{pages.server_port}"
    servers = {case: g.ResetServer(tls, lambda found, ok, frames=frames: frames, f"{base}/landed")
               for case, frames in CASES.items()}

    with Camoufox(**g.launch_kwargs(i_know_what_im_doing=True)) as browser:
        context = browser.new_context(ignore_https_errors=True)
        for case, server in servers.items():
            page, failures = context.new_page(), []
            page.on("requestfailed", lambda request, failures=failures: failures.append(request.failure))
            page.goto(f"{base}/form?{server.port}")
            page.evaluate("document.forms[0].submit()")
            target = f"https://127.0.0.1:{server.port}/"
            deadline = time.monotonic() + 15
            while page.url != target and time.monotonic() < deadline:
                page.wait_for_timeout(100)
            page.wait_for_timeout(1000)  # a measurement: let a late failure or a late document show
            shown = page.evaluate("[document.documentURI.split('?')[0].slice(0, 40), document.body ? "
                                  "document.body.innerText.slice(0, 40) : null]")
            print(f"  {case}: request bodies={server.bodies}, url={'the form target' if page.url == target else page.url}, "
                  f"document={shown[0]!r}, text={shown[1]!r}, failures={failures}", flush=True)
            page.close()
        context.close()


if __name__ == "__main__":
    main()
