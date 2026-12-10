"""CS 666 extra experiments. Needs harness.py in the same folder. Standard library, plus matplotlib for the plot.
E1 dense q sweep (n=16)         E2 short IV (n=8)
E3 CBC$ birthday attack         E4 multi-block CTR$: interval-overlap attack vs lecture bound
E5 HMAC-SHA256 as the PRF       E6 IVs drawn without replacement
All "random functions/permutations" are lazily sampled dicts (the ideal world), except E5.
Advantage = Pr[Right => 1] - Pr[Left => 1], as in the course.
"""
import hmac, hashlib, json, math, secrets, sys, time
from fractions import Fraction
from harness import (random_function, CTRRandom, CTRStateful, lr_game, estimate_adv,
                     birthday_adversary, collision_prob)

def tight(n, q):   return q * (q - 1) / 2 ** (n + 1)          # one-block tight bound
def lecture(n, l, q): return 2 * (q - 1) * l / 2 ** n           # lecture CTR$ bound, PRF term 0
def row(*cols):    return " ".join(f"{c:>12}" if isinstance(c, str) else f"{c:>12.4f}" for c in cols)

# ---------- schemes used only here ----------
def random_permutation(n):
    fwd, used = {}, set()
    def P(x):
        if x not in fwd:
            while True:                                  # sample an unused output
                y = secrets.randbits(n)
                if y not in used: break
            fwd[x] = y; used.add(y)
        return fwd[x]
    return P

class CBCRandom:
    """CBC$, one block: (IV, P(M xor IV)) with a random permutation P and a fresh random IV."""
    def __init__(self, n): self.n, self.P = n, random_permutation(n)
    def enc(self, m, nonce=None):
        iv = secrets.randbits(self.n); return (iv, self.P(m ^ iv))

class CTRHMAC:
    """CTR$ one block, but F is HMAC-SHA256 under a fresh random key, truncated to n bits."""
    def __init__(self, n):
        self.n, self.key = n, secrets.token_bytes(32)
    def F(self, x):
        d = hmac.new(self.key, x.to_bytes(4, "big"), hashlib.sha256).digest()
        return int.from_bytes(d[:4], "big") >> (32 - self.n)
    def enc(self, m, nonce=None):
        r = secrets.randbits(self.n); return (r, self.F(r) ^ m)

class CTRNoRepl:
    """CTR with IVs drawn uniformly WITHOUT replacement: IVs never repeat."""
    def __init__(self, n): self.n, self.F, self.used = n, random_function(n), set()
    def enc(self, m, nonce=None):
        while True:
            r = secrets.randbits(self.n)
            if r not in self.used: break
        self.used.add(r); return (r, self.F(r) ^ m)

class CTRMulti:
    """CTR$ for m-block messages: IV c, pad inputs c+1..c+m (mod N), as on lecture 4 p59."""
    def __init__(self, n): self.n, self.N, self.F = n, 2 ** n, random_function(n)
    def enc(self, msg, nonce=None):
        c = secrets.randbits(self.n)
        return (c, [self.F((c + 1 + j) % self.N) ^ b for j, b in enumerate(msg)])

def overlap_adversary(q, m):
    """Query i: LR(M0_i, 0^m), where all blocks of all M0_i are distinct.
    Output 1 iff two blocks from different queries used the same pad input AND have equal ciphertext."""
    def A(LR):
        N, seen, out = LR.N, {}, 0
        for i in range(q):
            msg0 = [i * m + j + 1 for j in range(m)]
            c, blocks = LR(msg0, [0] * m)
            for j, ct in enumerate(blocks):
                x = (c + 1 + j) % N
                if x in seen and seen[x] == ct: out = 1
                seen[x] = ct
        return out
    return A

def lr_game_multi(adversary, b, n):
    s = CTRMulti(n)
    def LR(m0, m1, nonce=None): return s.enc(m1 if b == 1 else m0)
    LR.N = s.N
    return adversary(LR)

def estimate_multi(adversary, n, trials):
    p1 = sum(lr_game_multi(adversary, 1, n) for _ in range(trials)) / trials
    p0 = sum(lr_game_multi(adversary, 0, n) for _ in range(trials)) / trials
    return p1 - p0, math.sqrt(p1 * (1 - p1) / trials + p0 * (1 - p0) / trials), p1, p0

def iip_exact(N, q, m):
    """Exact Pr[some pair of q random length-m arcs on Z_N overlaps], q*m <= N.
    Disjoint count = N * (q-1)! * C(N - q*m + q - 1, q - 1)."""
    ways = N * math.factorial(q - 1) * math.comb(N - q * m + q - 1, q - 1)
    return float(1 - Fraction(ways, N ** q))

R = {}
def log(s=""): print(s, flush=True)

if __name__ == "__main__":
    t0 = time.time()
    # ---------- E1 ----------
    n, N = 16, 2 ** 16
    log("E1  CTR$ one block, n=16: dense q sweep (3000 trials per point)")
    pts = []
    for q in (8, 16, 32, 48, 64, 96, 128, 160, 192, 256, 320, 384, 448, 512, 640, 768):
        adv, se, _, _ = estimate_adv(CTRRandom, birthday_adversary(q), n, 3000)
        pts.append(dict(q=q, measured=adv, se=se, exact=collision_prob(N, q), tight=tight(n, q), lecture=lecture(n, q, q)))
    R["E1"] = pts
    log(row("q", "measured", "+/- se", "exact", "tight", "lecture"))
    for p in pts: log(row(str(p["q"]), p["measured"], p["se"], p["exact"], p["tight"], p["lecture"]))
    log(f"   [{time.time()-t0:.0f}s]")

    # ---------- E2 ----------
    n, N = 8, 256
    log("\nE2  CTR$ one block, SHORT IV n=8 (20000 trials)")
    pts = []
    for q in (4, 8, 12, 16, 24, 32, 48, 64):
        adv, se, _, _ = estimate_adv(CTRRandom, birthday_adversary(q), n, 20000)
        pts.append(dict(q=q, measured=adv, se=se, exact=collision_prob(N, q), tight=tight(n, q), lecture=lecture(n, q, q)))
    R["E2"] = pts
    log(row("q", "measured", "+/- se", "exact", "tight", "lecture"))
    for p in pts: log(row(str(p["q"]), p["measured"], p["se"], p["exact"], p["tight"], p["lecture"]))
    log(f"   [{time.time()-t0:.0f}s]")

    # ---------- E3 ----------
    n, N = 16, 2 ** 16
    log("\nE3  CBC$ one block, same attack as CTR$ (random permutation, 5000 trials)")
    pts = []
    for q in (16, 64, 128, 256, 512):
        adv, se, p1, p0 = estimate_adv(CBCRandom, birthday_adversary(q), n, 5000)
        pts.append(dict(q=q, measured=adv, se=se, left=p0, exact=collision_prob(N, q), cbc_bound=q * q / N))
    R["E3"] = pts
    log(row("q", "measured", "+/- se", "Pr[Left=>1]", "exact C", "l^2/2^n"))
    for p in pts: log(row(str(p["q"]), p["measured"], p["se"], p["left"], p["exact"], p["cbc_bound"]))
    log(f"   [{time.time()-t0:.0f}s]")

    # ---------- E4 ----------
    log("\nE4  Multi-block CTR$, n=16: overlap attack (10000 trials). l = q*m total blocks")
    pts = []
    for m, q in ((1, 128), (1, 256), (4, 64), (4, 128), (16, 32), (16, 48), (64, 16), (64, 24)):
        adv, se, p1, p0 = estimate_multi(overlap_adversary(q, m), n, 10000)
        ex = iip_exact(N, q, m)
        ub = q * (q - 1) * (2 * m - 1) / (2 * N)
        lec = lecture(n, q * m, q)
        pts.append(dict(m=m, q=q, measured=adv, se=se, left=p0, exact=ex, union=ub, lecture=lec, ratio=lec / ex))
    R["E4"] = pts
    log(row("m", "q", "measured", "+/- se", "Left", "exact", "union bd", "lecture", "lec/exact"))
    for p in pts: log(row(str(p["m"]), str(p["q"]), p["measured"], p["se"], p["left"], p["exact"], p["union"], p["lecture"], p["ratio"]))
    log(f"   [{time.time()-t0:.0f}s]")

    # ---------- E5 ----------
    n, N = 16, 2 ** 16
    log("\nE5  CTR$ one block with HMAC-SHA256 truncated to 16 bits as F (3000 trials)")
    pts = []
    for q in (64, 256, 512):
        adv, se, _, _ = estimate_adv(CTRHMAC, birthday_adversary(q), n, 3000)
        pts.append(dict(q=q, measured=adv, se=se, exact=collision_prob(N, q)))
    R["E5"] = pts
    log(row("q", "measured", "+/- se", "exact C"))
    for p in pts: log(row(str(p["q"]), p["measured"], p["se"], p["exact"]))
    log(f"   [{time.time()-t0:.0f}s]")

    # ---------- E6 ----------
    log("\nE6  Birthday attack on IVs drawn WITHOUT replacement (q=512, 5000 trials)")
    adv, se, p1, p0 = estimate_adv(CTRNoRepl, birthday_adversary(512), n, 5000)
    R["E6"] = dict(measured=adv, se=se, right=p1, left=p0)
    log(f"   advantage = {adv:.4f} +/- {se:.4f}  (Right={p1:.4f}, Left={p0:.4f})")
    log(f"   [{time.time()-t0:.0f}s]")
    json.dump(R, open("results.json", "w"), indent=1)

    # ---------- plots ----------
    try:
        import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
        fig, axs = plt.subplots(1, 2, figsize=(11, 4.2))
        for ax, key, title in ((axs[0], "E1", "n = 16 (65,536 IVs)"), (axs[1], "E2", "n = 8 (256 IVs)")):
            d = R[key]; qs = [p["q"] for p in d]
            ax.errorbar(qs, [p["measured"] for p in d], yerr=[2 * p["se"] for p in d], fmt="o", ms=4, color="k", label="measured (±2 se)")
            ax.plot(qs, [p["exact"] for p in d], "-", color="tab:blue", label="exact C(2^n, q)")
            ax.plot(qs, [p["tight"] for p in d], "--", color="tab:green", label="tight bound q(q-1)/2^(n+1)")
            ax.plot(qs, [p["lecture"] for p in d], ":", color="tab:red", label="lecture bound 2(q-1)q/2^n")
            ax.set_ylim(0, 1.05); ax.set_xlabel("q (LR queries)"); ax.set_ylabel("advantage"); ax.set_title(title)
            ax.grid(alpha=.3)
        axs[0].legend(fontsize=8, loc="center right")
        plt.tight_layout(); plt.savefig("ctr_birthday_sweep.png", dpi=150)
        log("\nsaved ctr_birthday_sweep.png and results.json")
    except Exception as e:
        log(f"\nplot skipped: {e}")
    log(f"total {time.time()-t0:.0f}s")
