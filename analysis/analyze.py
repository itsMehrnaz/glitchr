"""Glitchr analysis: python3 analyze.py report.csv [outdir]  -> figures + summary tables"""
import sys, os
import pandas as pd, numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

csv = sys.argv[1] if len(sys.argv) > 1 else "report.csv"
out = sys.argv[2] if len(sys.argv) > 2 else "figs"
os.makedirs(out, exist_ok=True)
d = pd.read_csv(csv)
d["check"] = d.target.str.split("_").str[0]
d["variant"] = np.where(d.protected == 1, "protected", "unprotected")
d["bypass"] = (d.verdict == "Bypass").astype(int)
models = ["skip", "insn_flip", "reg_flip", "flag_flip"]
names = {"skip": "Instruction skip", "insn_flip": "Instruction-word bit-flip",
         "reg_flip": "Register bit-flip (R0-R3)", "flag_flip": "Flag flip (NZCV)"}
checks = ["pin", "flag", "boot"]
BLUE, ORANGE = "#257de0", "#f47230"
INK, GRID = "#191919", "#e3e3e3"
plt.rcParams.update({"font.size": 10, "axes.edgecolor": GRID, "axes.labelcolor": INK,
                     "xtick.color": INK, "ytick.color": INK, "text.color": INK})

# ---- table 1: bypass % per target x model
t1 = (d.groupby(["target", "fault_model"]).bypass.agg(["sum", "count"])
        .assign(pct=lambda x: 100 * x["sum"] / x["count"]).reset_index())
piv = t1.pivot(index="target", columns="fault_model", values="pct")[models].round(2)
piv.to_csv(f"{out}/table_bypass_pct.csv")
print("\nBypass % per routine and fault model\n", piv)

# ---- table 2: verdict mix per model
mix = pd.crosstab(d.fault_model, d.verdict, normalize="index").mul(100).round(1)
mix.to_csv(f"{out}/table_verdict_mix.csv")
print("\nVerdict mix % per fault model\n", mix)

# ---- bootstrap-free uncertainty: bypass rate with Wilson interval (pooled over wrong inputs)
def wilson(k, n, z=1.96):
    if n == 0: return (0, 0)
    p = k / n; den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return 100 * (c - h), 100 * (c + h)

# ---- Fig 1: bypass % by check, unprotected vs protected, one panel per model
fig, axes = plt.subplots(1, 4, figsize=(13, 3.6), sharey=False)
for ax, m in zip(axes, models):
    x = np.arange(len(checks)); w = 0.36
    for j, (var, col) in enumerate([("unprotected", BLUE), ("protected", ORANGE)]):
        vals = []
        for c in checks:
            s = d[(d.fault_model == m) & (d.check == c) & (d.variant == var)]
            vals.append(100 * s.bypass.mean())
        bars = ax.bar(x + (j - .5) * w, vals, w - 0.04, color=col, label=var)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + max(vals + [1]) * 0.02, f"{v:.1f}",
                    ha="center", va="bottom", fontsize=8)
    ax.set_title(names[m], fontsize=10)
    ax.set_xticks(x); ax.set_xticklabels(checks)
    ax.set_ylim(0, None)
    ax.yaxis.grid(True, color=GRID, lw=.8); ax.set_axisbelow(True)
    for s in ("top", "right", "left"): ax.spines[s].set_visible(False)
    ax.tick_params(left=False)
axes[0].set_ylabel("Bypass rate (% of injected faults)")
h,l=axes[0].get_legend_handles_labels()
fig.legend(h,l,frameon=False,loc="lower center",ncol=2)
fig.tight_layout(rect=(0,0.07,1,1))
fig.savefig(f"{out}/fig1_bypass_by_model.png", dpi=200)
plt.close(fig)

# ---- Fig 2: where are the weak instructions? heatmap of bypass rate per static instruction
tg = ["pin_unprotected", "pin_protected", "flag_unprotected", "flag_protected",
      "boot_unprotected", "boot_protected"]
fig, axes = plt.subplots(2, 3, figsize=(13, 6.2), gridspec_kw={"hspace":0.5})
cmap = matplotlib.colors.LinearSegmentedColormap.from_list("seq", ["#f3f7fd", "#257de0", "#0b3a73"])
for ax, t in zip(axes.T.flatten(), tg):
    s = d[d.target == t]
    n = s.insn_idx.max() + 1
    grid = np.full((len(models), n), np.nan)
    for i, m in enumerate(models):
        g = s[s.fault_model == m].groupby("insn_idx").bypass.mean()
        for k, v in g.items(): grid[i, k] = 100 * v
    im = ax.imshow(grid, cmap=cmap, vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(range(n)); ax.set_xticklabels([f"i{k}" for k in range(n)], fontsize=8)
    ax.set_yticks(range(len(models))); ax.set_yticklabels(["skip", "insn-flip", "reg-flip", "flag-flip"], fontsize=8)
    ax.set_title(t, fontsize=10)
    for i in range(len(models)):
        for k in range(n):
            v = grid[i, k]
            if not np.isnan(v):
                ax.text(k, i, f"{v:.0f}" if v >= 1 else ("<1" if v > 0 else "0"), ha="center", va="center",
                        fontsize=7, color="white" if v > 50 else INK)
    for sp in ax.spines.values(): sp.set_visible(False)
fig.colorbar(im, ax=axes, shrink=.8, label="Bypass rate (%) when that static instruction is attacked")
fig.savefig(f"{out}/fig2_instruction_heatmap.png", dpi=200, bbox_inches="tight")
plt.close(fig)

# ---- Table 3: single points of failure (skip) -> static instruction with bypass rate 100%
spf = (d[d.fault_model == "skip"].groupby(["target", "insn_idx"]).bypass.mean().mul(100)
        .reset_index().query("bypass > 0").round(1))
spf.to_csv(f"{out}/table_skip_spof.csv", index=False)
print("\nSkip: instructions whose single skip bypasses (% of wrong inputs)\n", spf.to_string(index=False))

# ---- Table 4: Hamming-distance dependence of skip/reg/insn bypass
hd = d.assign(hdb=pd.cut(d.hd, [0, 1, 2, 8, 32], labels=["1", "2", "3-8", ">8"]))
t4 = hd.groupby(["variant", "check", "hdb"], observed=True).bypass.mean().mul(100).round(2).unstack()
t4.to_csv(f"{out}/table_hd.csv")
print("\nBypass % (all models) by Hamming distance bucket\n", t4)

# ---- Table 5: protected vs unprotected pooled by model with Wilson 95% CI
rows = []
for m in models:
    for var in ("unprotected", "protected"):
        s = d[(d.fault_model == m) & (d.variant == var)]
        lo, hi = wilson(s.bypass.sum(), len(s))
        rows.append((m, var, len(s), s.bypass.sum(), round(100 * s.bypass.mean(), 2), round(lo, 2), round(hi, 2)))
t5 = pd.DataFrame(rows, columns=["model", "variant", "n", "bypass", "pct", "ci_lo", "ci_hi"])
t5.to_csv(f"{out}/table_pooled_ci.csv", index=False)
print("\nPooled by variant (Wilson 95% CI; runs are not independent -> indicative only)\n", t5.to_string(index=False))

# ---- Table 6: reg-flip bypasses split by which register was flipped (r0 = output register itself)
rf = d[d.fault_model == "reg_flip"]
t6 = rf.groupby(["target", "reg"]).bypass.sum().unstack(fill_value=0)
t6.to_csv(f"{out}/table_regflip_by_reg.csv")
print("\nReg-flip bypass count by flipped register\n", t6)
