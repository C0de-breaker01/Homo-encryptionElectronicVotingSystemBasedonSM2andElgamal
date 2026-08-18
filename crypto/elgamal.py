"""ElGamal over Z_p^* (RFC 3526 2048-bit MODP Group 14)."""

import os
from typing import Tuple

# RFC 3526 safe prime p = 2q + 1, g=4 generates the order-q subgroup
_MODP_2048_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16
)


def generate_keypair() -> dict:
    """生成 ElGamal 密钥对（强制 2048-bit MODP Group 14）。

    使用 RFC 3526 Group 14 2048-bit MODP 群。
    g=4 是该群的阶为 q 的子群生成元。
    """
    p = _MODP_2048_P
    g = 4
    q = (p - 1) // 2
    x_bytes = (q.bit_length() + 7) // 8
    x = int.from_bytes(os.urandom(x_bytes), "big") % (q - 1) + 1
    h = pow(g, x, p)
    return {"p": p, "q": q, "g": g, "h": h, "x": x}


def encrypt(pk: dict, m: int) -> Tuple[int, int]:
    """加密 m (1 <= m < p)，返回 (c1, c2)。"""
    p, g, h = pk["p"], pk["g"], pk["h"]
    q = (p - 1) // 2
    r_bytes = (q.bit_length() + 7) // 8
    r = int.from_bytes(os.urandom(r_bytes), "big") % (q - 1) + 1
    return (pow(g, r, p), (m * pow(h, r, p)) % p)


def decrypt(sk: dict, c1: int, c2: int) -> int:
    """解密 (c1, c2)，返回明文 m。"""
    p, x = sk["p"], sk["x"]
    s = pow(c1, x, p)
    return (c2 * pow(s, -1, p)) % p


class ElGamal:
    """ElGamal 密码系统封装类。"""

    def __init__(self, keypair: dict = None):
        if keypair:
            self._pk = keypair
            self._sk = {"p": keypair["p"], "x": keypair["x"]}
        else:
            kp = generate_keypair()
            self._pk = {"p": kp["p"], "g": kp["g"], "h": kp["h"]}
            self._sk = {"p": kp["p"], "x": kp["x"]}

    @property
    def pk(self) -> dict:
        return dict(self._pk)

    def encrypt(self, m: int) -> Tuple[int, int]:
        return encrypt(self._pk, m)

    def decrypt(self, c1: int, c2: int) -> int:
        return decrypt(self._sk, c1, c2)

    def get_public_params(self) -> dict:
        return {"p": hex(self._pk["p"]), "g": hex(self._pk["g"]), "h": hex(self._pk["h"])}