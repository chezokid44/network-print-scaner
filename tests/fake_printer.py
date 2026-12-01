"""A fake IPP printer for tests: builds Get-Printer-Attributes replies and
serves them over HTTP on a local port."""

from __future__ import annotations

import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from printscan.scanner import ipp


def _value(tag: int, name: str, raw: bytes) -> bytes:
    n = name.encode()
    return struct.pack(">BH", tag, len(n)) + n + struct.pack(">H", len(raw)) + raw


def attr(tag: int, name: str, *values) -> bytes:
    out = b""
    for i, v in enumerate(values):
        if isinstance(v, bool):
            raw = b"\x01" if v else b"\x00"
        elif isinstance(v, int):
            raw = struct.pack(">i", v)
        else:
            raw = v.encode() if isinstance(v, str) else v
        out += _value(tag, name if i == 0 else "", raw)
    return out


def printer_response(status: int = 0, extra: bytes = b"") -> bytes:
    body = struct.pack(">BBHI", 1, 1, status, 1)
    body += bytes([ipp.TAG_OPERATION])
    body += attr(ipp.TAG_CHARSET, "attributes-charset", "utf-8")
    body += attr(ipp.TAG_LANGUAGE, "attributes-natural-language", "en")
    body += bytes([0x04])  # printer-attributes-tag
    body += attr(ipp.TAG_TEXT, "printer-make-and-model", "HP LaserJet Pro M404dn")
    body += attr(ipp.TAG_TEXT, "printer-device-id",
                 "MFG:HP;MDL:HP LaserJet Pro M404dn;CMD:PJL,PCL;SN:VNB3K12345;")
    body += attr(ipp.TAG_TEXT, "printer-location", "Floor 2 Finance")
    body += attr(ipp.TAG_TEXT, "printer-firmware-string-version", "002_2306A")
    body += attr(ipp.TAG_ENUM, "printer-state", 3)
    body += attr(ipp.TAG_KEYWORD, "printer-state-reasons", "none")
    body += attr(ipp.TAG_INTEGER, "printer-impressions-completed", 48213)
    # A collection, which the decoder must skip cleanly.
    body += _value(ipp.TAG_BEGIN_COLLECTION, "media-col-default", b"")
    body += _value(ipp.TAG_MEMBER_NAME, "", b"media-size")
    body += _value(ipp.TAG_BEGIN_COLLECTION, "", b"")
    body += _value(ipp.TAG_MEMBER_NAME, "", b"x-dimension")
    body += _value(ipp.TAG_INTEGER, "", struct.pack(">i", 21000))
    body += _value(ipp.TAG_END_COLLECTION, "", b"")
    body += _value(ipp.TAG_END_COLLECTION, "", b"")
    body += attr(ipp.TAG_NAME, "marker-names", "Black Cartridge HP 59A", "Imaging Drum")
    body += attr(ipp.TAG_INTEGER, "marker-levels", 63, -3)
    body += attr(ipp.TAG_KEYWORD, "marker-types", "toner-cartridge", "opc")
    body += attr(0x49, "marker-colors", "#000000", "none")
    body += extra
    body += bytes([ipp.TAG_END])
    return body


class FakeIppPrinter:
    """Serves ``printer_response()`` at ``path``; other paths get 404."""

    def __init__(self, path: str = "/ipp/print", port: int = 0, host: str = "127.0.0.1"):
        self.path = path
        self.requests: list[tuple[str, bytes]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                outer.requests.append((self.path, body))
                if self.path != outer.path:
                    self.send_response(404)
                    self.end_headers()
                    return
                reply = printer_response()
                self.send_response(200)
                self.send_header("Content-Type", "application/ipp")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer((host, port), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
