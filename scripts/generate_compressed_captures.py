#!/usr/bin/env python3
"""Generate deterministic gzip-compressed capture fixtures for SQL and remote tests."""

import gzip
import io
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "test" / "data"
OUT = DATA / "compressed"


def gzip_bytes(payload: bytes) -> bytes:
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", compresslevel=9, fileobj=buffer, mtime=0) as handle:
        handle.write(payload)
    return buffer.getvalue()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    sources = {
        "sample.pcap.gz": DATA / "sample.pcap",
        "sample.pcap_gz": DATA / "sample.pcap",
        "sample.pcapng.gz": DATA / "sample.pcapng",
        "dns_messages.pcap.gz": DATA / "dns" / "messages.pcap",
        "streams.pcap.gz": DATA / "reassembly" / "streams.pcap",
        "tls_session.pcap.gz": DATA / "tls" / "session.pcap",
        "truncated_payload.pcap.gz": DATA / "truncated" / "payload.pcap",
    }
    for target, source in sources.items():
        (OUT / target).write_bytes(gzip_bytes(source.read_bytes()))
    (OUT / "not_gzip.pcap.gz").write_bytes(b"not a gzip stream")


if __name__ == "__main__":
    main()
