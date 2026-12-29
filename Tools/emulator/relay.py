"""Raw packet access to the Trezor emulator, for the Swift tests of the library's own framing.

The emulator listens for its 64-byte USB packets on UDP 127.0.0.1:21324 inside the trezor-user-env
container, a port the container does not publish. The tests run this file in the container with
`docker exec -i` and talk to it over stdin and stdout, in frames of one kind byte and 64 bytes:

  'P'  a packet, to or from the emulator
  'Y'  press "yes" on the emulated screen (no answer)
  'C'  read the 6-digit pairing code from the emulated screen (answered with 'C')
"""
import re
import socket
import sys
import threading
import time

from trezorlib.debuglink import DebugLink
from trezorlib.transport.udp import UdpTransport

SIZE = 64
out_lock = threading.Lock()


def emit(kind: bytes, body: bytes) -> None:
    with out_lock:
        sys.stdout.buffer.write(kind + body.ljust(SIZE, b"\0"))
        sys.stdout.buffer.flush()


wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
wire.connect(("127.0.0.1", 21324))


def pump() -> None:
    while True:
        packet = wire.recv(SIZE)
        if len(packet) == SIZE:
            emit(b"P", packet)


debug = DebugLink(UdpTransport("127.0.0.1:21325"))  # opens itself
threading.Thread(target=pump, daemon=True).start()
print("relay ready", file=sys.stderr, flush=True)

while True:
    frame = sys.stdin.buffer.read(1 + SIZE)
    if len(frame) < 1 + SIZE:
        break
    kind, body = frame[:1], frame[1:]
    if kind == b"P":
        wire.send(body)
    elif kind == b"Y":
        time.sleep(0.2)
        debug.press_yes()
    elif kind == b"C":
        for _ in range(50):
            text = debug.read_layout().text_content() + " " + debug.read_layout().screen_content()
            code = re.search(r"\b(\d{3})\s?(\d{3})\b", text)
            if code:
                break
            time.sleep(0.1)
        emit(b"C", ("".join(code.groups()) if code else "").encode())
