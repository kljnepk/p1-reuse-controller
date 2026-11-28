"""Render the README figure from the recorded HTTP counters. Requires Matplotlib."""

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
from matplotlib.ticker import MaxNLocator


def main():
    directory = Path(__file__).resolve().parent
    report = json.loads((directory.parents[1] / "examples/checkout.json").read_text())
    trials = sum(report["probes"].values())
    strategies = (
        ("Full replay", "full_replay", "full_replay_http_calls"),
        ("Checkpoint replay", "checkpoint", "checkpoint_http_calls"),
    )
    rows = []
    for label, key, total_key in strategies:
        stages = report["calls_by_stage"][key]
        decision = stages["origin"]
        upstream = sum(stages[stage] for stage in ("normalize", "context", "prepare"))
        if decision + upstream != report[total_key]:
            raise ValueError(f"Inconsistent stage counts for {label}")
        rows.append((label, decision, upstream))

    ink, muted = "#132d35", "#40545b"
    target_color, upstream_color = "#176b66", "#c5d3da"
    figure = plt.figure(figsize=(8.8, 3.0), facecolor="#ffffff")
    figure.text(0.035, 0.84, f"HTTP calls across {trials} checkout trials",
                fontsize=19, weight="bold", color=ink)
    axis = figure.add_axes((0.253, 0.29, 0.603, 0.43))
    axis.set_axisbelow(True)
    maximum = max(decision + upstream for _, decision, upstream in rows)
    axis.set_xlim(0, maximum)
    axis.set_ylim(-0.50, 1.50)
    axis.grid(axis="x", color="#e6ebee", linewidth=0.8)
    axis.xaxis.set_major_locator(MaxNLocator(nbins=4, integer=True))
    if maximum % 4 == 0:
        axis.set_xticks([maximum * n // 4 for n in range(5)])
    axis.tick_params(axis="x", length=0, pad=5, labelsize=10, colors=muted)
    axis.set_yticks([])
    for spine in axis.spines.values():
        spine.set_visible(False)

    figure.text(0.943, 0.745, "Total", ha="center", color=muted, fontsize=11)
    for y, (label, decision, upstream) in zip((1, 0), rows):
        axis.text(-0.026, y, label, transform=axis.get_yaxis_transform(), ha="right",
                  va="center", color=ink, fontsize=13)
        axis.barh(y, decision, height=0.64, color=target_color)
        axis.text(decision / 2, y, str(decision), ha="center", va="center",
                  color="white", fontsize=13, weight="bold")
        if upstream:
            axis.barh(y, upstream, left=decision, height=0.64, color=upstream_color)
            axis.text(decision + upstream / 2, y, str(upstream), ha="center", va="center",
                      color=ink, fontsize=13, weight="bold")
        axis.text((0.943 - 0.253) / 0.603, y, str(decision + upstream),
                  transform=axis.get_yaxis_transform(), ha="center", va="center",
                  color=ink, fontsize=15, weight="bold", clip_on=False)

    handles = [Patch(facecolor=target_color, label="Decision service"),
               Patch(facecolor=upstream_color, label="Upstream services")]
    figure.legend(handles=handles, loc="lower left", bbox_to_anchor=(0.247, 0.028),
                  ncol=2, frameon=False, fontsize=11, labelcolor=ink,
                  handlelength=1.0, handletextpad=0.5, columnspacing=1.7)
    figure.savefig(directory / "checkout-replay.png", dpi=180,
                   metadata={"Title": "Checkout replay HTTP calls"})
    plt.close(figure)


if __name__ == "__main__":
    main()
