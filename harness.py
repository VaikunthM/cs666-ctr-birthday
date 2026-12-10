"""CS 666 harness: LR game, birthday attack on CTR$, stateful CTR, nonce reuse.
Standard library only. One-block messages, so a message and a block are both n-bit integers.
The "random function" is a lazily filled dict: the ideal world from the proof, not a real PRF.
"""
import math
import secrets

# ---------- ideal PRF: lazily sampled random function ----------
def random_function(n):
    table = {}
    def F(x):
        if x not in table:                  # first time x is asked: pick the answer
            table[x] = secrets.randbits(n)  # later asks return the same answer
        return table[x]
    return F

# ---------- three schemes (one block each) ----------
class CTRRandom:
    """CTR$: ciphertext = (r, F(r) xor M) with a fresh random IV r each time."""
    def __init__(self, n):
        self.n, self.F = n, random_function(n)
    def enc(self, m, nonce=None):
        r = secrets.randbits(self.n)
        return (r, self.F(r) ^ m)

class CTRStateful:
    """Stateful CTR: IV is a counter that only goes up, so no PRF input repeats."""
    def __init__(self, n):
        self.n, self.F, self.ctr = n, random_function(n), 0
    def enc(self, m, nonce=None):
        if self.ctr >= 2 ** self.n:
            raise RuntimeError("counter exhausted")  # would wrap and reuse inputs
        r, self.ctr = self.ctr, self.ctr + 1
        return (r, self.F(r) ^ m)

class CTRNonce:
    """Nonce-based CTR: the caller supplies the nonce and promises never to repeat it."""
    def __init__(self, n):
        self.n, self.F = n, random_function(n)
    def enc(self, m, nonce):
        return (nonce, self.F(nonce) ^ m)

# ---------- the LR game ----------
def lr_game(scheme_cls, adversary, b, n):
    """Left game is b = 0, Right game is b = 1. Returns the adversary's output bit."""
    scheme = scheme_cls(n)                           # Initialize: fresh key/function
    def LR(m0, m1, nonce=None):
        return scheme.enc(m1 if b == 1 else m0, nonce)   # encrypt M_b
    return adversary(LR)

def estimate_adv(scheme_cls, adversary, n, trials):
    """Adv = Pr[Right => 1] - Pr[Left => 1], with a standard error."""
    p1 = sum(lr_game(scheme_cls, adversary, 1, n) for _ in range(trials)) / trials
    p0 = sum(lr_game(scheme_cls, adversary, 0, n) for _ in range(trials)) / trials
    se = math.sqrt(p1 * (1 - p1) / trials + p0 * (1 - p0) / trials)
    return p1 - p0, se, p1, p0

# ---------- adversaries ----------
def birthday_adversary(q):
    """Query LR(<i>, <0>) for i = 1..q. Output 1 iff two replies share an IV and a body."""
    def A(LR):
        seen = {}                                    # IV -> body
        out = 0
        for i in range(1, q + 1):
            iv, body = LR(i, 0)
            if iv in seen and seen[iv] == body:      # same pad was used, same message
                out = 1
            seen[iv] = body
        return out
    return A

def nonce_reuse_adversary(LR):
    """Reuse nonce V. Query LR(A, A) then LR(A, B) with B != A. Output 1 iff bodies differ."""
    V, a, bmsg = 7, 0, 1
    c1 = LR(a, a, V)
    c2 = LR(a, bmsg, V)
    return int(c2 != c1)

# ---------- theory ----------
def collision_prob(N, q):
    """C(N, q) = 1 - (1-1/N)(1-2/N)...(1-(q-1)/N)."""
    p = 1.0
    for i in range(1, q):
        p *= 1 - i / N
    return 1 - p

if __name__ == "__main__":
    n = 16
    N = 2 ** n
    print(f"CTR$ with n = {n}  (IV space N = {N})")
    print(f"{'q':>4} {'trials':>7} {'exact C(N,q)':>13} {'q(q-1)/2^(n+1)':>15} "
          f"{'lecture bound':>14} {'measured':>9} {'+/- se':>8}")
    for q in (16, 64, 128, 256, 512):
        trials = 100000 if q == 16 else 10000
        adv, se, _, _ = estimate_adv(CTRRandom, birthday_adversary(q), n, trials)
        exact = collision_prob(N, q)
        tight = q * (q - 1) / 2 ** (n + 1)
        lecture = 2 * (q - 1) * q / 2 ** n
        print(f"{q:>4} {trials:>7} {exact:>13.4f} {tight:>15.4f} {lecture:>14.4f} {adv:>9.4f} {se:>8.4f}")
    print("\nStateful CTR (same attack, q = 512):")
    adv, se, p1, p0 = estimate_adv(CTRStateful, birthday_adversary(512), n, 10000)
    print(f"  measured advantage = {adv:.4f} +/- {se:.4f}  (Right={p1:.4f}, Left={p0:.4f})")
    print("\nNonce-based CTR with a repeated nonce:")
    adv, se, p1, p0 = estimate_adv(CTRNonce, nonce_reuse_adversary, n, 10000)
    print(f"  measured advantage = {adv:.4f}  (Right={p1:.4f}, Left={p0:.4f})")
