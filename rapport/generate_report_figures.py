"""Generate high-resolution academic figures for the CloudTrail Sentinel LaTeX report.

Reads real data from `data/`, `models/`, and `reports/metrics.json` so every
chart in the report reflects actual project outputs.
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
MODELS_DIR = PROJECT_ROOT / "models"
REPORTS_DIR = PROJECT_ROOT / "reports"
FIGURES_DIR = PROJECT_ROOT / "rapport" / "figures"

FIGURES_DIR.mkdir(parents=True, exist_ok=True)

plt.rcParams.update(
    {
        "figure.dpi": 200,
        "savefig.dpi": 200,
        "font.size": 10,
        "axes.titlesize": 11.5,
        "axes.titleweight": "bold",
        "axes.edgecolor": "#cbd5e1",
        "axes.grid": True,
        "grid.alpha": 0.25,
        "grid.linestyle": "--",
    }
)


def make_architecture_figure() -> None:
    fig, ax = plt.subplots(figsize=(11, 4.2))
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 4.2)
    ax.axis("off")

    def draw_box(x: float, y: float, w: float, h: float, title: str, body: str, fc: str, ec: str) -> None:
        box = mpatches.FancyBboxPatch(
            (x, y),
            w,
            h,
            boxstyle="round,pad=0.12,rounding_size=0.12",
            facecolor=fc,
            edgecolor=ec,
            linewidth=1.8,
        )
        ax.add_patch(box)
        ax.text(x + w / 2, y + h - 0.34, title, ha="center", va="top", fontsize=9.5, fontweight="bold", color="#0f172a")
        ax.text(x + w / 2, y + h / 2 - 0.16, body, ha="center", va="center", fontsize=8.0, color="#334155")

    draw_box(0.2, 1.4, 1.8, 1.5, "1. Logs CloudTrail", "JSON synthétiques\n8 061 événements\n14 jours / 10 identités", "#e0f2fe", "#0284c7")
    draw_box(2.35, 1.4, 1.85, 1.5, "2. Validation", "Schéma Pydantic v2\nHorodatages UTC\nUnicité eventID", "#dbeafe", "#2563eb")
    draw_box(4.55, 1.4, 1.95, 1.5, "3. Préparation & Features", "Normalisation rôles\nFenêtres 15 min\n19 variables + baseline", "#ede9fe", "#7c3aed")
    draw_box(6.85, 2.35, 1.95, 1.4, "4a. Détection IA/Règles", "Règles heuristiques\nIsolation Forest\nRandom Forest", "#fef3c7", "#d97706")
    draw_box(6.85, 0.45, 1.95, 1.4, "4b. Évaluation Test", "Split Jours 12-14\nF1, FPR, Scénarios\nDélai de détection", "#dcfce7", "#16a34a")
    draw_box(9.15, 2.35, 1.65, 1.4, "5a. API FastAPI", "/health, /models\n/metrics, /analyze\nSwagger /docs", "#fee2e2", "#dc2626")
    draw_box(9.15, 0.45, 1.65, 1.4, "5b. Streamlit UI", "5 pages SOC\nGraphiques Plotly\nExport CSV alertes", "#e0e7ff", "#4f46e5")

    arrow_kw = dict(arrowstyle="->,head_width=0.25,head_length=0.25", color="#334155", lw=1.6)
    ax.annotate("", xy=(2.32, 2.15), xytext=(2.03, 2.15), arrowprops=arrow_kw)
    ax.annotate("", xy=(4.52, 2.15), xytext=(4.23, 2.15), arrowprops=arrow_kw)
    ax.annotate("", xy=(6.82, 3.0), xytext=(6.53, 2.35), arrowprops=arrow_kw)
    ax.annotate("", xy=(6.82, 1.25), xytext=(6.53, 1.95), arrowprops=arrow_kw)
    ax.annotate("", xy=(9.12, 3.05), xytext=(8.83, 3.05), arrowprops=arrow_kw)
    ax.annotate("", xy=(9.98, 1.90), xytext=(9.98, 2.32), arrowprops=dict(arrowstyle="<->,head_width=0.22,head_length=0.22", color="#334155", lw=1.5))

    ax.set_title("Architecture globale du système CloudTrail Sentinel", pad=8, fontsize=12.5)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig1_architecture.png", bbox_inches="tight")
    plt.close(fig)


def make_dataset_distribution_figure() -> None:
    train_df = pd.read_csv(DATA_DIR / "train.csv", keep_default_na=False)
    val_df = pd.read_csv(DATA_DIR / "validation.csv", keep_default_na=False)
    test_df = pd.read_csv(DATA_DIR / "test.csv", keep_default_na=False)
    full_df = pd.concat([train_df, val_df, test_df], ignore_index=True)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.3))

    # Left: Daily event volume with chronological split shading
    daily = full_df.groupby(["day_index", "is_malicious"]).size().unstack(fill_value=0)
    days = daily.index.values
    ax1.bar(days, daily.get(0, 0), label="Événements normaux", color="#38bdf8", edgecolor="#0284c7", linewidth=0.5)
    ax1.bar(
        days,
        daily.get(1, 0),
        bottom=daily.get(0, 0),
        label="Événements suspects",
        color="#ef4444",
        edgecolor="#b91c1c",
        linewidth=0.5,
    )
    ax1.axvline(8.5, color="#0f172a", linestyle="--", linewidth=1.4)
    ax1.axvline(11.5, color="#0f172a", linestyle="--", linewidth=1.4)
    ymax = (daily.sum(axis=1).max()) * 1.15
    ax1.set_ylim(0, ymax)
    ax1.text(4.5, ymax * 0.93, "Train (J1-J8)", ha="center", fontweight="bold", fontsize=9, color="#1e3a8a")
    ax1.text(10.0, ymax * 0.93, "Val (J9-J11)", ha="center", fontweight="bold", fontsize=9, color="#b45309")
    ax1.text(13.0, ymax * 0.93, "Test (J12-J14)", ha="center", fontweight="bold", fontsize=9, color="#15803d")
    ax1.set_xlabel("Jour de simulation (1 à 14)")
    ax1.set_ylabel("Nombre d'événements CloudTrail")
    ax1.set_title("Répartition chronologique et découpage anti-fuite")
    ax1.set_xticks(range(1, 15))
    ax1.legend(loc="lower right", frameon=True)

    # Right: Events per scenario across splits
    mal_df = full_df[full_df["is_malicious"] == 1].copy()
    mal_df["split"] = np.where(
        mal_df["day_index"] <= 8,
        "Train (J1-J8)",
        np.where(mal_df["day_index"] <= 11, "Validation (J9-J11)", "Test (J12-J14)"),
    )
    scen_labels = {
        "privilege_escalation": "Élévation de\nprivilèges",
        "compromised_credentials": "Identifiants\ncompromis",
        "persistence_defense_evasion": "Persistance &\névasion",
    }
    piv = mal_df.groupby(["scenario_id", "split"]).size().unstack(fill_value=0)
    scen_order = ["privilege_escalation", "compromised_credentials", "persistence_defense_evasion"]
    split_order = ["Train (J1-J8)", "Validation (J9-J11)", "Test (J12-J14)"]
    piv = piv.reindex(index=scen_order, columns=split_order, fill_value=0)

    x = np.arange(len(scen_order))
    width = 0.25
    colors = ["#2563eb", "#f59e0b", "#16a34a"]
    for i, sp in enumerate(split_order):
        bars = ax2.bar(x + (i - 1) * width, piv[sp].values, width, label=sp, color=colors[i])
        for bar in bars:
            h = bar.get_height()
            ax2.text(bar.get_x() + bar.get_width() / 2, h + 1.5, f"{int(h)}", ha="center", va="bottom", fontsize=8)

    ax2.set_xticks(x)
    ax2.set_xticklabels([scen_labels[s] for s in scen_order])
    ax2.set_ylabel("Nombre d'événements suspects")
    ax2.set_title("Événements malveillants par scénario et par split")
    ax2.set_ylim(0, piv.values.max() * 1.2)
    ax2.legend(loc="upper right", frameon=True)

    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig2_dataset_distribution.png", bbox_inches="tight")
    plt.close(fig)


def make_model_comparison_figure(metrics: dict) -> None:
    models = metrics["models"]
    model_keys = ["heuristic_rules", "isolation_forest", "random_forest"]
    model_names = ["Règles heuristiques", "Isolation Forest", "Random Forest"]
    metric_keys = ["accuracy", "precision", "recall", "f1_score"]
    metric_labels = ["Exactitude\n(Accuracy)", "Précision\n(Precision)", "Rappel\n(Recall)", "Score F1\n(F1-Score)"]

    fig, ax = plt.subplots(figsize=(9.5, 4.4))
    x = np.arange(len(metric_keys))
    width = 0.25
    colors = ["#0284c7", "#f59e0b", "#16a34a"]

    for i, (mkey, mname) in enumerate(zip(model_keys, model_names)):
        vals = [models[mkey][k] for k in metric_keys]
        bars = ax.bar(x + (i - 1) * width, vals, width, label=mname, color=colors[i])
        for bar, val in zip(bars, vals):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                val + 0.015,
                f"{val:.3f}",
                ha="center",
                va="bottom",
                fontsize=8.5,
                fontweight="bold",
            )

    ax.set_xticks(x)
    ax.set_xticklabels(metric_labels)
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("Score (Jeu de test Jours 12-14)")
    ax.set_title("Comparaison des performances sur le jeu de test (985 fenêtres de 15 min)")
    ax.legend(loc="lower right", frameon=True)

    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig3_model_comparison.png", bbox_inches="tight")
    plt.close(fig)


def make_confusion_matrices_figure(metrics: dict) -> None:
    models = metrics["models"]
    model_keys = ["heuristic_rules", "isolation_forest", "random_forest"]
    model_names = ["Règles heuristiques", "Isolation Forest", "Random Forest"]

    fig, axes = plt.subplots(1, 3, figsize=(11.2, 3.6))
    for ax, mkey, mname in zip(axes, model_keys, model_names):
        cm = np.array(models[mkey]["confusion_matrix"]["matrix"])
        ax.imshow(cm, cmap="Blues", aspect="auto")
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(["Prédit\nNormal", "Prédit\nSuspect"])
        ax.set_yticklabels(["Réel\nNormal", "Réel\nSuspect"])
        ax.set_title(f"{mname}\n(F1={models[mkey]['f1_score']:.4f})")
        ax.grid(False)

        thresh = cm.max() / 2.0
        labels = [["TN", "FP"], ["FN", "TP"]]
        for r in range(2):
            for c in range(2):
                color = "white" if cm[r, c] > thresh else "#0f172a"
                ax.text(
                    c,
                    r,
                    f"{cm[r, c]}\n({labels[r][c]})",
                    ha="center",
                    va="center",
                    fontsize=10.5,
                    fontweight="bold",
                    color=color,
                )

    fig.suptitle("Matrices de confusion au niveau des fenêtres (Jeu de test : 970 normales, 15 suspectes)", fontsize=12, fontweight="bold", y=1.03)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig4_confusion_matrices.png", bbox_inches="tight")
    plt.close(fig)


def make_delay_and_fpr_figure(metrics: dict) -> None:
    models = metrics["models"]
    model_keys = ["heuristic_rules", "isolation_forest", "random_forest"]
    model_names = ["Règles\nheuristiques", "Isolation\nForest", "Random\nForest"]
    colors = ["#0284c7", "#f59e0b", "#16a34a"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.3))

    # Left: Detection delay boxplot + points
    delay_lists = [
        [inc["detection_delay_minutes"] for inc in models[k]["detection_delay"]["incidents"] if inc["detected"]]
        for k in model_keys
    ]
    bp = ax1.boxplot(delay_lists, tick_labels=model_names, patch_artist=True, widths=0.45)
    for patch, col in zip(bp["boxes"], colors):
        patch.set_facecolor(col)
        patch.set_alpha(0.35)
    for i, vals in enumerate(delay_lists, start=1):
        ax1.scatter(np.full(len(vals), i), vals, color=colors[i - 1], s=42, zorder=5)
        mean_v = float(np.mean(vals))
        ax1.text(i + 0.25, mean_v, f"moy={mean_v:.1f}m", fontsize=8.5, fontweight="bold", color="#0f172a")
    ax1.set_ylabel("Délai de détection (minutes)")
    ax1.set_title("Délai de détection par incident (9/9 détectés)")

    # Right: FPR per identity (benign test windows)
    identities = sorted(models["heuristic_rules"]["identity_fpr"].keys())
    x = np.arange(len(identities))
    width = 0.26
    for i, (mkey, mname) in enumerate(zip(model_keys, ["Règles heuristiques", "Isolation Forest", "Random Forest"])):
        fprs = [models[mkey]["identity_fpr"][ident]["false_positive_rate"] * 100.0 for ident in identities]
        ax2.bar(x + (i - 1) * width, fprs, width, label=mname, color=colors[i])
    ax2.set_xticks(x)
    ax2.set_xticklabels(identities, rotation=32, ha="right", fontsize=8.5)
    ax2.set_ylabel("Taux de faux positifs (%)")
    ax2.set_title("Taux de faux positifs par identité (fenêtres bénignes)")
    ax2.set_ylim(0, max(2.5, max(models["heuristic_rules"]["identity_fpr"][i]["false_positive_rate"] * 100 for i in identities) * 1.35))
    ax2.legend(loc="upper right", frameon=True)

    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig5_detection_delay_and_fpr.png", bbox_inches="tight")
    plt.close(fig)


def make_feature_importance_figure() -> None:
    rf_bundle = joblib.load(MODELS_DIR / "random_forest.joblib")
    feature_cols = joblib.load(MODELS_DIR / "feature_columns.joblib")
    importances = rf_bundle["model"].feature_importances_

    order = np.argsort(importances)[::-1][:12][::-1]
    top_names = [feature_cols[i] for i in order]
    top_vals = [importances[i] for i in order]

    fig, ax = plt.subplots(figsize=(9.2, 4.5))
    bars = ax.barh(top_names, top_vals, color="#2563eb", alpha=0.85)
    for bar, val in zip(bars, top_vals):
        ax.text(val + 0.004, bar.get_y() + bar.get_height() / 2, f"{val:.3f}", va="center", fontsize=8.5)
    ax.set_xlabel("Importance relative (Gini)")
    ax.set_title("Top 12 des variables comportementales les plus discriminantes (Random Forest)")
    ax.set_xlim(0, max(top_vals) * 1.18)

    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig6_feature_importance.png", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    with (REPORTS_DIR / "metrics.json").open("r", encoding="utf-8") as fh:
        metrics = json.load(fh)

    make_architecture_figure()
    make_dataset_distribution_figure()
    make_model_comparison_figure(metrics)
    make_confusion_matrices_figure(metrics)
    make_delay_and_fpr_figure(metrics)
    make_feature_importance_figure()

    created = sorted(p.name for p in FIGURES_DIR.glob("*.png"))
    print("Generated figures:", created)


if __name__ == "__main__":
    main()
