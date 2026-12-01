from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Final

HEADER_STRUCT: Final = struct.Struct("!BBH16sI")
HEADER_SIZE: Final = HEADER_STRUCT.size  # 24
MAX_FRAME_PAYLOAD: Final = 65_536
SUPPORTED_VERSION: Final = 1


class MessageType(IntEnum):
    PING = 1
    PONG = 2
    FIND_NODE_REQUEST = 10
    FIND_NODE_RESPONSE = 11
    STORE_REQUEST = 20
    STORE_RESPONSE = 21
    FIND_VALUE_REQUEST = 30
    FIND_VALUE_RESPONSE = 31
    TUNNEL_BUILD = 40
    TUNNEL_BUILD_OK = 41
    TUNNEL_BUILD_FAIL = 42
    TUNNEL_DATA = 50
    TUNNEL_ACK = 51
    TUNNEL_CLOSE = 52
    APP_MESSAGE = 60
    APP_ACK = 61
    ERROR = 255


class FrameError(Exception):
    """Ошибка кадрирования: неверная версия, длина или тип."""


@dataclass(frozen=True, slots=True)
class Frame:
    version: int
    type: int
    flags: int
    request_id: bytes
    payload: bytes


def encode_frame(
    msg_type: int,
    payload: bytes = b"",
    request_id: bytes | None = None,
    flags: int = 0,
    version: int = SUPPORTED_VERSION,
) -> bytes:
    if version != SUPPORTED_VERSION:
        raise FrameError(f"unsupported version: {version}")
    if not 0 <= msg_type <= 0xFF:
        raise FrameError(f"message type out of range: {msg_type}")
    if not 0 <= flags <= 0xFFFF:
        raise FrameError(f"flags out of range: {flags}")
    if request_id is None:
        import os
        request_id = os.urandom(16)
    if len(request_id) != 16:
        raise FrameError(f"request_id must be 16 bytes, got {len(request_id)}")
    if len(payload) > MAX_FRAME_PAYLOAD:
        raise FrameError(
            f"payload length {len(payload)} exceeds MAX_FRAME_PAYLOAD "
            f"({MAX_FRAME_PAYLOAD})"
        )

    header = HEADER_STRUCT.pack(
        version, int(msg_type), flags, request_id, len(payload)
    )
    return header + payload


class FrameDecoder:
    """Потоковый декодер: принимает произвольные куски TCP-потока."""

    def __init__(self, max_payload: int = MAX_FRAME_PAYLOAD) -> None:
        self._buf = bytearray()
        self._max_payload = max_payload

    def feed(self, data: bytes) -> list[Frame]:
        """Добавить данные; вернуть все полностью собранные кадры."""
        self._buf.extend(data)
        frames: list[Frame] = []
        while True:
            frame = self._try_extract_one()
            if frame is None:
                return frames
            frames.append(frame)

    def _try_extract_one(self) -> Frame | None:
        if len(self._buf) < HEADER_SIZE:
            return None

        version, msg_type, flags, request_id, payload_len = HEADER_STRUCT.unpack(
            self._buf[:HEADER_SIZE]
        )

        if version != SUPPORTED_VERSION:
            raise FrameError(f"unsupported version: {version}")
        if payload_len > self._max_payload:
            # КРИТИЧНО: проверка ДО выделения буфера под payload
            raise FrameError(
                f"declared payload_length {payload_len} exceeds limit "
                f"{self._max_payload}"
            )

        total = HEADER_SIZE + payload_len
        if len(self._buf) < total:
            return None

        payload = bytes(self._buf[HEADER_SIZE:total])
        del self._buf[:total]
        return Frame(
            version=version,
            type=msg_type,
            flags=flags,
            request_id=bytes(request_id),
            payload=payload,
        )

    @property
    def buffered(self) -> int:
        """Сколько байт сейчас лежит в буфере (для тестов и диагностики)."""
        return len(self._buf)