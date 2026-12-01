import os
import struct

import pytest

from p2p.transport.frame import (
    HEADER_STRUCT,
    HEADER_SIZE,
    MAX_FRAME_PAYLOAD,
    FrameDecoder,
    FrameError,
    MessageType,
    encode_frame,
)


def test_header_size_is_24():
    assert HEADER_SIZE == 24


def test_roundtrip_single_frame():
    rid = os.urandom(16)
    payload = b"hello"
    raw = encode_frame(MessageType.PING, payload, request_id=rid)
    dec = FrameDecoder()
    frames = dec.feed(raw)
    assert len(frames) == 1
    f = frames[0]
    assert f.version == 1
    assert f.type == MessageType.PING
    assert f.request_id == rid
    assert f.payload == payload
    assert dec.buffered == 0


def test_partial_header_then_rest():
    raw = encode_frame(MessageType.PING, b"abc")
    dec = FrameDecoder()
    assert dec.feed(raw[:10]) == []      # только часть заголовка
    assert dec.feed(raw[10:HEADER_SIZE]) == []  # заголовок целиком, payload нет
    frames = dec.feed(raw[HEADER_SIZE:])
    assert len(frames) == 1
    assert frames[0].payload == b"abc"


def test_partial_payload_then_rest():
    payload = b"x" * 1000
    raw = encode_frame(MessageType.APP_MESSAGE, payload)
    dec = FrameDecoder()
    assert dec.feed(raw[:HEADER_SIZE + 300]) == []
    frames = dec.feed(raw[HEADER_SIZE + 300:])
    assert len(frames) == 1
    assert frames[0].payload == payload


def test_multiple_frames_in_one_feed():
    r1, r2, r3 = os.urandom(16), os.urandom(16), os.urandom(16)
    raw = b"".join([
        encode_frame(MessageType.PING, b"a", request_id=r1),
        encode_frame(MessageType.PONG, b"bb", request_id=r2),
        encode_frame(MessageType.APP_MESSAGE, b"ccc", request_id=r3),
    ])
    dec = FrameDecoder()
    frames = dec.feed(raw)
    assert [f.request_id for f in frames] == [r1, r2, r3]
    assert [f.payload for f in frames] == [b"a", b"bb", b"ccc"]
    assert dec.buffered == 0


def test_one_hundred_frames_variable_length():
    rng = os.urandom
    raw_parts = []
    expected = []
    for i in range(100):
        size = i * 13 % 2000
        payload = rng(size)
        rid = rng(16)
        raw_parts.append(encode_frame(MessageType.APP_MESSAGE, payload, request_id=rid))
        expected.append((rid, payload))
    raw = b"".join(raw_parts)

    dec = FrameDecoder()
    frames = []
    # подаём случайными кусками
    pos = 0
    step_sizes = [1, 7, 23, 24, 25, 100, 511, 4096]
    si = 0
    while pos < len(raw):
        step = step_sizes[si % len(step_sizes)]
        si += 1
        frames.extend(dec.feed(raw[pos:pos + step]))
        pos += step
    frames.extend(dec.feed(b""))

    assert len(frames) == 100
    for f, (rid, payload) in zip(frames, expected):
        assert f.request_id == rid
        assert f.payload == payload


def test_oversized_payload_length_rejected_before_buffer_allocation():
    # Собираем заголовок вручную: length = MAX + 1, payload отсутствует.
    header = HEADER_STRUCT.pack(1, MessageType.PING, 0, os.urandom(16), MAX_FRAME_PAYLOAD + 1)
    dec = FrameDecoder()
    with pytest.raises(FrameError, match="declared payload_length"):
        dec.feed(header)


def test_unsupported_version_rejected():
    header = HEADER_STRUCT.pack(99, MessageType.PING, 0, os.urandom(16), 0)
    dec = FrameDecoder()
    with pytest.raises(FrameError, match="unsupported version"):
        dec.feed(header)


def test_unknown_type_does_not_break_decoder():
    rid = os.urandom(16)
    raw = encode_frame(200, b"opaque", request_id=rid)  # тип вне enum, но валидный байт
    dec = FrameDecoder()
    frames = dec.feed(raw)
    assert len(frames) == 1
    assert frames[0].type == 200
    assert frames[0].payload == b"opaque"