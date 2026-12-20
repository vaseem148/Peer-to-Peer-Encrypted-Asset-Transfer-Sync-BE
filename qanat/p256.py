"""Points of the curve P-256, for SPAKE2 only.

`cryptography` signs and agrees on keys, but it cannot add two points, and SPAKE2 needs that. Python
integers do not take the same time for every value, so this is fit for a person at a terminal who
makes one guess per connection, not for a server that answers millions of measured requests. The
server never calls it.
"""

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B

Point = tuple[int, int]
Jacobian = tuple[int, int, int]

G: Point = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
_INFINITY: Jacobian = (1, 1, 0)


def decode(data: bytes) -> Point:
    """Reads a compressed or uncompressed point and refuses everything that is not on the curve."""
    if len(data) == 65 and data[0] == 4:
        x, y = int.from_bytes(data[1:33], "big"), int.from_bytes(data[33:], "big")
    elif len(data) == 33 and data[0] in (2, 3):
        x = int.from_bytes(data[1:], "big")
        y = pow(x**3 - 3 * x + B, (P + 1) // 4, P)
        y = y if y % 2 == data[0] - 2 else P - y
    else:
        raise ValueError("Not a point of P-256")
    if x >= P or y >= P or (y * y - x**3 + 3 * x - B) % P:
        raise ValueError("Not a point of P-256")
    return x, y


def encode(point: Point) -> bytes:
    return b"\x04" + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def negate(point: Point) -> Point:
    return point[0], -point[1] % P


def add(a: Point, b: Point) -> Point:
    return _affine(_add((*a, 1), (*b, 1)))


def multiply(scalar: int, point: Point) -> Point:
    """Montgomery's ladder: an addition and a doubling for every bit, whatever the bit is."""
    low, high = _INFINITY, (*point, 1)
    for bit in range(255, -1, -1):
        if scalar >> bit & 1:
            low, high = _add(low, high), _double(high)
        else:
            low, high = _double(low), _add(low, high)
    return _affine(low)


def _affine(point: Jacobian) -> Point:
    x, y, z = point
    if z == 0:
        raise ValueError("The point at infinity has no coordinates")
    inverse = pow(z, -1, P)
    return x * inverse**2 % P, y * inverse**3 % P


def _double(point: Jacobian) -> Jacobian:
    x, y, z = point
    if z == 0:
        return _INFINITY
    delta, gamma = z * z % P, y * y % P
    beta = x * gamma % P
    alpha = 3 * (x - delta) * (x + delta) % P
    x3 = (alpha * alpha - 8 * beta) % P
    z3 = ((y + z) ** 2 - gamma - delta) % P
    y3 = (alpha * (4 * beta - x3) - 8 * gamma * gamma) % P
    return x3, y3, z3


def _add(a: Jacobian, b: Jacobian) -> Jacobian:
    if a[2] == 0:
        return b
    if b[2] == 0:
        return a
    (x1, y1, z1), (x2, y2, z2) = a, b
    zz1, zz2 = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * zz2 % P, x2 * zz1 % P
    s1, s2 = y1 * z2 * zz2 % P, y2 * z1 * zz1 % P
    if u1 == u2:
        return _double(a) if s1 == s2 else _INFINITY
    h, r = u2 - u1, s2 - s1
    hh = h * h % P
    hhh, v = h * hh % P, u1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    return x3, (r * (v - x3) - s1 * hhh) % P, h * z1 * z2 % P
