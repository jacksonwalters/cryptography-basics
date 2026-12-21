"""Decode the two Hello messages in an OpenSSL s_client -msg trace."""

import re
import sys
from pathlib import Path

KEY_SHARE = 0x0033
X25519 = 0x001D
X25519_MLKEM768 = 0x11EC


class Reader:
    """Read TLS's length-prefixed fields while tracking byte offsets."""

    def __init__(self, data, offset=0):
        self.data = data
        self.offset = offset

    def take(self, size):
        end = self.offset + size
        if end > len(self.data):
            raise ValueError("truncated TLS field")
        value = self.data[self.offset:end]
        self.offset = end
        return value

    def number(self, size):
        return int.from_bytes(self.take(size), "big")

    def vector(self, length_size):
        return self.take(self.number(length_size))

    def remaining(self):
        return len(self.data) - self.offset


def show_hello(name, message):
    """Print an actual Hello and annotate its single key share in this lab."""
    client = name == "ClientHello"
    hello = Reader(message)
    message_type = hello.number(1)
    body_length = hello.number(3)
    if message_type != (1 if client else 2) or body_length != hello.remaining():
        raise ValueError(f"invalid {name} header")

    hello.take(2 + 32)  # legacy version and random
    hello.vector(1)  # legacy session ID
    if client:
        hello.vector(2)  # offered cipher suites
        hello.vector(1)  # legacy compression methods
    else:
        hello.take(2 + 1)  # selected cipher suite and legacy compression method

    extension_length = hello.number(2)
    if extension_length != hello.remaining():
        raise ValueError(f"invalid {name} extension list")

    while hello.remaining():
        extension_offset = hello.offset
        extension_type = hello.number(2)
        extension_data = hello.vector(2)
        if extension_type == KEY_SHARE:
            break
    else:
        raise ValueError(f"{name} has no key_share extension")

    share = Reader(extension_data)
    if client and share.number(2) != share.remaining():
        raise ValueError("invalid ClientHello key share list")
    group = share.number(2)
    key_exchange = share.vector(2)
    if share.remaining():
        raise ValueError(f"expected one {name} key share in this lab")
    key_offset = extension_offset + 4 + share.offset - len(key_exchange)

    if group == X25519:
        group_name = "X25519"
        components = [("X25519 public share", 32)]
    elif group == X25519_MLKEM768:
        group_name = "X25519MLKEM768"
        kem_component = ("ML-KEM-768 encapsulation key", 1184) if client else (
            "ML-KEM-768 ciphertext", 1088
        )
        components = [kem_component, ("X25519 public share", 32)]
    else:
        raise ValueError(f"unexpected group 0x{group:04x}")
    if len(key_exchange) != sum(size for _, size in components):
        raise ValueError(f"invalid {group_name} key_exchange length")

    print(f"\n{name} ({len(message)} bytes, including the 4-byte handshake header)")
    print(f"  key_share extension at byte {extension_offset} (type 0x0033)")
    print(f"  {'Offered' if client else 'Selected'} group: {group_name} (0x{group:04x})")
    print(f"  key_exchange: {len(key_exchange)} bytes starting at byte {key_offset}")
    offset = 0
    for label, size in components:
        prefix = key_exchange[offset:offset + min(8, size)].hex(" ")
        print(f"  key_exchange[{offset}:{offset + size}]  {label} ({size} bytes): {prefix} ...")
        offset += size

    print("  Full Hello hex (offsets relative to its handshake header)")
    for offset in range(0, len(message), 16):
        print(f"    {offset:04x}  {message[offset:offset + 16].hex(' ')}")


def main(trace):
    # OpenSSL labels each protocol message and indents its hex on following lines.
    hellos = re.findall(
        r"^(>>>|<<<)[^\n]*, Handshake \[length [0-9a-fA-F]+\], (ClientHello|ServerHello)\n"
        r"((?:[ \t]+[0-9a-fA-F ]+\n)+)",
        trace,
        flags=re.MULTILINE,
    )
    if [(direction, name) for direction, name, _ in hellos] != [
        (">>>", "ClientHello"), ("<<<", "ServerHello"),
    ]:
        raise ValueError("expected one outgoing ClientHello and one incoming ServerHello")
    for _, name, hex_dump in hellos:
        show_hello(name, bytes.fromhex(hex_dump))


if __name__ == "__main__":
    try:
        main(Path(sys.argv[1]).read_text())
    except (OSError, ValueError) as error:
        sys.exit(f"Could not decode TLS trace: {error}")
