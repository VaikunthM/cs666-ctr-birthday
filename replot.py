"""Redraw the sweep figure from results.json (no experiments are rerun).

Usage:  python3 replot.py
Reads results.json, writes ctr_birthday_sweep.png (same name, overwrites).
Changes from the original plot: the green line is labelled as the union
bound on C(2^n, q), and the error bars are +/- 1 standard error, matching Table 1.
"""
import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

r = json.load(open("results.json"))
fig, axs = plt.subplots(1, 2, figsize=(11, 4.2))
for ax, key, n in ((axs[0], "E1", 16), (axs[1], "E2", 8)):
    d = r[key]
    qs = [p["q"] for p in d]
    ax.errorbar(qs, [p["measured"] for p in d], yerr=[p["se"] for p in d],
                fmt="o", ms=4, color="k", label=r"measured ($\pm$1 s.e.)")
    ax.plot(qs, [p["exact"] for p in d], "-", color="tab:blue",
            label=r"exact $C(2^n,q)$")
    ax.plot(qs, [p["tight"] for p in d], "--", color="tab:green",
            label=r"union bound $q(q-1)/2^{n+1}$")
    ax.plot(qs, [p["lecture"] for p in d], ":", color="tab:red",
            label=r"BDJR97 bound $2(q-1)q/2^n$")
    ax.set_ylim(0, 1.05)
    ax.set_xlabel("q (LR queries)")
    ax.set_ylabel("advantage")
    ax.set_title(f"n = {n} ({2**n:,} IVs)")
    ax.grid(alpha=0.3)
axs[0].legend(fontsize=8, loc="lower right")
plt.tight_layout()
plt.savefig("ctr_birthday_sweep.png", dpi=150)
print("saved ctr_birthday_sweep.png")
