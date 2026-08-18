"""ElGamal 同态投票 + SM2 签名验证。"""

from typing import List, Tuple
from .elgamal import ElGamal, encrypt, decrypt


class ElGamalVote:
    """管理基于 ElGamal 同态加密的投票过程。"""

    def __init__(self, elgamal: ElGamal = None):
        if elgamal is not None:
            self._eg = elgamal
        else:
            self._eg = ElGamal()
        self._pk = self._eg.pk
        self._sk = {"p": self._eg.pk["p"], "x": self._eg._sk["x"]}

    @property
    def public_params(self) -> dict:
        return self._eg.get_public_params()

    def encode_vote(self, vote: int) -> int:
        if vote == 0: return 1
        elif vote == 1: return self._pk["g"]
        raise ValueError("Vote must be 0 or 1")

    @staticmethod
    def decode_tally(g_sum: int, g: int, p: int, max_voters: int) -> int:
        # max_voters ≤ 20 时线性扫描，> 20 时使用 BSGS O(sqrt(n))
        if max_voters <= 20:
            cur = 1
            for i in range(max_voters + 1):
                if cur == g_sum:
                    return i
                cur = (cur * g) % p
            return -1
        # Baby-step Giant-step 求解离散对数
        import math
        m = int(math.isqrt(max_voters)) + 1
        baby = {}
        cur = 1
        for j in range(m):
            baby[cur] = j
            cur = (cur * g) % p
        factor = pow(g, -m, p)
        cur = g_sum
        for i in range(m):
            if cur in baby:
                return i * m + baby[cur]
            cur = (cur * factor) % p
        return -1

    def cast_vote(self, vote: int) -> Tuple[int, int]:
        return encrypt(self._pk, self.encode_vote(vote))

    @staticmethod
    def aggregate(ciphertexts: List[Tuple[int, int]], p: int) -> Tuple[int, int]:
        if not ciphertexts:
            raise ValueError("No ciphertexts")
        c1, c2 = ciphertexts[0]
        for c1_i, c2_i in ciphertexts[1:]:
            c1 = (c1 * c1_i) % p
            c2 = (c2 * c2_i) % p
        return (c1, c2)

    def tally(self, c1_agg: int, c2_agg: int, max_voters: int) -> int:
        g_sum = decrypt(self._sk, c1_agg, c2_agg)
        return self.decode_tally(g_sum, self._pk["g"], self._pk["p"], max_voters)