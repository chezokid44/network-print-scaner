import asyncio
import struct

import pytest

from printscan.scanner import ipp

from .fake_printer import FakeIppPrinter, attr, printer_response


def test_request_encoding():
    body = ipp.encode_get_printer_attributes("ipp://10.0.0.5:631/ipp/print")
    assert body[:4] == bytes([1, 1, 0, 0x0B])
    status, attrs = ipp.decode_response(body)  # same wire format, so it round-trips
    assert attrs["printer-uri"] == ["ipp://10.0.0.5:631/ipp/print"]
    assert attrs["requested-attributes"] == ["all"]


def test_decode_and_parse_printer_attributes():
    status, attrs = ipp.decode_response(printer_response())
    assert status == 0
    assert attrs["marker-levels"] == [63, -3]
    assert "media-col-default" in attrs and attrs["media-col-default"] == []
    info = ipp.info_from_attributes("http://x", attrs)
    assert info.make_and_model == "HP LaserJet Pro M404dn"
    assert info.manufacturer_hint == "HP"
    assert info.serial_number == "VNB3K12345"
    assert info.firmware == "002_2306A"
    assert info.state == "idle" and info.state_reasons == []
    assert info.page_count == 48213
    assert [(s.name, s.percent, s.colour) for s in info.supplies] == [
        ("Black Cartridge HP 59A", 63, "black"), ("Imaging Drum", None, None)]


def test_text_with_language_and_device_id_fallback():
    lang = b"en"
    text = b"Canon iR-ADV C5535"
    raw = struct.pack(">H", len(lang)) + lang + struct.pack(">H", len(text)) + text
    body = struct.pack(">BBHI", 1, 1, 0, 1) + bytes([4])
    body += attr(ipp.TAG_TEXT_WITH_LANG, "printer-make-and-model", raw)
    body += bytes([3])
    _, attrs = ipp.decode_response(body)
    assert ipp.info_from_attributes("u", attrs).make_and_model == "Canon iR-ADV C5535"

    body = struct.pack(">BBHI", 1, 1, 0, 1) + bytes([4])
    body += attr(ipp.TAG_TEXT, "printer-device-id", "MANUFACTURER:Brother;MODEL:HL-L5100DN;")
    body += bytes([3])
    _, attrs = ipp.decode_response(body)
    info = ipp.info_from_attributes("u", attrs)
    assert info.make_and_model == "Brother HL-L5100DN"
    assert info.manufacturer_hint == "Brother"


def test_truncated_reply_raises():
    with pytest.raises(ipp.IppError):
        ipp.decode_response(b"\x01\x01")


def test_client_tries_paths_until_one_answers():
    with FakeIppPrinter(path="/ipp") as printer:
        info = asyncio.run(ipp.get_printer_attributes("127.0.0.1", 2, port=printer.port))
    assert info.make_and_model == "HP LaserJet Pro M404dn"
    assert info.url.endswith("/ipp")
    assert [p for p, _ in printer.requests] == ["/ipp/print", "/ipp"]
    # The request names the printer URI for the path it was sent to.
    _, sent = ipp.decode_response(printer.requests[-1][1])
    assert sent["printer-uri"] == [f"ipp://127.0.0.1:{printer.port}/ipp"]


def test_client_reports_why_when_nothing_answers():
    with FakeIppPrinter(path="/nowhere") as printer:
        with pytest.raises(ipp.IppError) as err:
            asyncio.run(ipp.get_printer_attributes("127.0.0.1", 2, port=printer.port,
                                                   paths=("/ipp/print",)))
    assert "HTTP 404" in str(err.value)
