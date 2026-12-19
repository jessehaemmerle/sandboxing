"""Minimal clamd client (INSTREAM protocol) – no third-party dependency.

Only raw bytes are streamed to the daemon; nothing here interprets the file.
"""

from __future__ import annotations

import socket
import struct

CHUNK = 64 * 1024


class ClamdError(Exception):
    pass


class Clamd:
    def __init__(self, host: str = "", port: int = 3310, unix_socket: str = "", timeout: float = 60.0) -> None:
        self.host, self.port, self.unix_socket, self.timeout = host, port, unix_socket, timeout

    @property
    def configured(self) -> bool:
        return bool(self.host or self.unix_socket)

    def _connect(self) -> socket.socket:
        try:
            if self.unix_socket:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                sock.connect(self.unix_socket)
            else:
                sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            return sock
        except OSError as exc:
            raise ClamdError(f"clamd nicht erreichbar: {exc}") from exc

    @staticmethod
    def _read_reply(sock: socket.socket) -> str:
        chunks = []
        while True:
            try:
                data = sock.recv(4096)
            except OSError as exc:
                raise ClamdError(f"clamd-Antwort abgebrochen: {exc}") from exc
            if not data:
                break
            chunks.append(data)
            if b"\x00" in data or sum(map(len, chunks)) > 65536:
                break
        return b"".join(chunks).split(b"\x00", 1)[0].decode("utf-8", "replace").strip()

    def _command(self, command: bytes) -> str:
        with self._connect() as sock:
            sock.sendall(b"z" + command + b"\x00")
            return self._read_reply(sock)

    def status(self) -> dict:
        """Engine/signature info, e.g. 'ClamAV 1.4.1/27500/Fri Dec 18 ...'."""
        if not self.configured:
            return {"available": False, "version": "", "error": "nicht konfiguriert"}
        try:
            if self._command(b"PING") != "PONG":
                raise ClamdError("unerwartete Antwort auf PING")
            return {"available": True, "version": self._command(b"VERSION")[:200], "error": ""}
        except ClamdError as exc:
            return {"available": False, "version": "", "error": str(exc)[:200]}

    def scan_file(self, path) -> tuple[str, str]:
        """Return ("clean"|"found"|"error", signature-or-message)."""
        try:
            with self._connect() as sock, open(path, "rb") as handle:
                sock.sendall(b"zINSTREAM\x00")
                while True:
                    chunk = handle.read(CHUNK)
                    if not chunk:
                        break
                    sock.sendall(struct.pack(">I", len(chunk)) + chunk)
                sock.sendall(struct.pack(">I", 0))
                reply = self._read_reply(sock)
        except (OSError, ClamdError) as exc:
            return "error", str(exc)[:200]
        # "stream: OK" | "stream: Win.Test.EICAR_HDB-1 FOUND" | "... ERROR"
        body = reply.split(":", 1)[1].strip() if ":" in reply else reply
        if body == "OK":
            return "clean", ""
        if body.endswith("FOUND"):
            return "found", body[: -len("FOUND")].strip()[:200]
        return "error", body[:200]
