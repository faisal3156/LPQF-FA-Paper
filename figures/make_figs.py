"""Redraws Figs. 4 and 5 of the paper from the tables of the results archive (same data as the notebook's
fig_handover / fig_energy; only the layout differs). Usage: python make_figs.py <results-dir> <out-dir>"""
import sys, os, pandas as pd, numpy as np, matplotlib
matplotlib.use("Agg"); import matplotlib.pyplot as plt
R, OUT = sys.argv[1], sys.argv[2]
KEYS = ["ours", "pqcaie", "qrsc", "qsdta", "opuf"]
NAMES = {"ours": "LPQF-FA", "pqcaie": "PQCAIE", "qrsc": "QRSC-IoTH", "qsdta": "QS-DTA", "opuf": "OPUF-Hybrid"}
COLORS = {"ours": "#1b6ca8", "pqcaie": "#ef5675", "qrsc": "#ffa600", "qsdta": "#c2185b", "opuf": "#8c8c8c"}
plt.rcParams.update({"font.size": 8, "axes.spines.top": False, "axes.spines.right": False})
S2 = pd.read_csv(os.path.join(R, "tables", "sim_S2.csv"))
fig, ax = plt.subplots(1, 2, figsize=(7.2, 2.7))
for k in KEYS:
    d = S2[S2.scheme == k].groupby("N")[["p95_ms", "p99_ms"]].mean()
    ax[0].plot(d.index, d.p95_ms, "o-", color=COLORS[k], label=NAMES[k], lw=1.4, ms=3)
    ax[1].plot(d.index, d.p99_ms, "o-", color=COLORS[k], lw=1.4, ms=3)
Ns = sorted(S2.N.unique())
for a, t in zip(ax, ("P95", "P99")):
    a.set_xscale("log"); a.set_yscale("log"); a.set_xticks(Ns); a.set_xticklabels([str(n) for n in Ns]); a.minorticks_off()
    a.set_xlabel("Devices handing over within 1 s"); a.set_ylabel(f"{t} authentication time (ms)"); a.grid(True, which="major", lw=0.3, alpha=0.5)
ax[0].legend(fontsize=6.5, frameon=False, ncol=2)
fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig_handover.pdf")); plt.close(fig)
EN = pd.read_csv(os.path.join(R, "tables", "energy.csv")).set_index("key").loc[KEYS]
fig, ax = plt.subplots(figsize=(3.6, 2.7)); x = np.arange(len(KEYS))
ax.bar(x - 0.2, EN.device_energy_mJ, 0.4, color=[COLORS[k] for k in KEYS], label="full")
ax.bar(x + 0.2, EN.device_energy_amortised_mJ, 0.4, color=[COLORS[k] for k in KEYS], alpha=0.45, hatch="//", label="amortized (1 full + 10 fast)")
ax.set_yscale("log"); ax.legend(fontsize=6.5, frameon=False); ax.set_xticks(x); ax.set_xticklabels([NAMES[k] for k in KEYS], rotation=30, ha="right")
ax.set_ylabel("Device energy per auth. (mJ)"); ax.grid(True, axis="y", which="major", lw=0.3, alpha=0.5)
fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig_energy.pdf")); plt.close(fig)
print("ok")
# Fig. 6: hospital load (mean latency of routine re-authentications and shift-change handovers)
HL = pd.read_csv(os.path.join(R, "tables", "hospital_load.csv"))
LONG = {"ours": "LPQF-FA", "pqcaie": "PQCAIE [IoT'24]", "qrsc": "QRSC-IoTH [TNSE'25]", "qsdta": "QS-DTA [JBHI'26]", "opuf": "OPUF-Hybrid [IoTM'26]"}
fig, ax = plt.subplots(1, 2, figsize=(7.2, 2.8), sharey=True)
for j, (col, title) in enumerate((("routine_mean_ms", "Routine re-authentication"), ("handover_mean_ms", "Shift-change handover"))):
    for k in KEYS:
        for I, ls, mk in ((60.0, "-", "o"), (600.0, "--", "s")):
            d = HL[(HL.scheme == LONG[k]) & (HL.interval_s == I)].sort_values("devices")
            ax[j].plot(d.devices, d[col], ls, marker=mk, color=COLORS[k], lw=1.3, ms=3,
                       label=(NAMES[k] if I == 60.0 else None))
    ax[j].set_xscale("log"); ax[j].set_yscale("log"); Ns = sorted(HL.devices.unique())
    ax[j].set_xticks(Ns); ax[j].set_xticklabels([str(n) for n in Ns]); ax[j].minorticks_off()
    ax[j].set_xlabel("Devices per fog $N$"); ax[j].set_title(title, fontsize=8); ax[j].grid(True, which="major", lw=0.3, alpha=0.5)
ax[0].set_ylabel("Mean latency (ms)")
from matplotlib.lines import Line2D
h, l = ax[0].get_legend_handles_labels()
h += [Line2D([], [], color="k", ls="-", marker="o", ms=3, lw=1), Line2D([], [], color="k", ls="--", marker="s", ms=3, lw=1)]
l += ["$I$ = 60 s", "$I$ = 600 s"]
fig.legend(h, l, loc="upper center", ncol=7, fontsize=6.5, frameon=False, bbox_to_anchor=(0.5, 1.02))
fig.tight_layout(rect=(0, 0, 1, 0.92)); fig.savefig(os.path.join(OUT, "fig_hospital.pdf")); plt.close(fig)
print("ok hospital")
