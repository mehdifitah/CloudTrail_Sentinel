"""Generate an ultra-clear Input -> Code -> Output workflow diagram for CloudTrail Sentinel.

Shows in exact chronological order (Steps 1 to 8):
  - Column 1: Input files used for the task
  - Column 2: Python code files written by the team and what they do
  - Column 3: Output files generated automatically (or live result)
"""

from __future__ import annotations

from pathlib import Path

import matplotlib.patches as mpatches
import matplotlib.pyplot as plt

OUT_PATH = Path(__file__).resolve().parent / "figures" / "fig0_procedure_complete.png"
OUT_PATH.parent.mkdir(parents=True, exist_ok=True)


def draw_box(
    ax: plt.Axes,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    lines: list[str],
    fc: str,
    ec: str,
    title_color: str = "#0f172a",
    mono_title: bool = False,
) -> None:
    box = mpatches.FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.04,rounding_size=0.12",
        facecolor=fc,
        edgecolor=ec,
        linewidth=1.6,
        zorder=3,
    )
    ax.add_patch(box)

    top_y = y + h - 0.22
    ax.text(
        x + 0.16,
        top_y,
        title,
        ha="left",
        va="top",
        fontsize=9.2,
        fontweight="bold",
        family="monospace" if mono_title else "sans-serif",
        color=title_color,
        zorder=4,
    )

    curr_y = top_y - 0.30
    for line in lines:
        ax.text(
            x + 0.16,
            curr_y,
            line,
            ha="left",
            va="top",
            fontsize=8.2,
            color="#1e293b",
            zorder=4,
        )
        curr_y -= 0.27


def draw_arrow(ax: plt.Axes, x1: float, y1: float, x2: float, y2: float, color: str = "#334155", label: str = "") -> None:
    ax.annotate(
        "",
        xy=(x2, y2),
        xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>,head_width=0.30,head_length=0.38", color=color, lw=2.0),
        zorder=5,
    )
    if label:
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2 + 0.14
        ax.text(mx, my, label, ha="center", va="bottom", fontsize=7.6, fontweight="bold", color=color, zorder=6)


def main() -> None:
    fig, ax = plt.subplots(figsize=(17.5, 16.5), dpi=200)
    fig.patch.set_facecolor("#f8fafc")
    ax.set_facecolor("#f8fafc")
    ax.set_xlim(0, 17.5)
    ax.set_ylim(0, 16.5)
    ax.axis("off")

    # =========================================================================
    # HEADER BANNER
    # =========================================================================
    banner = mpatches.FancyBboxPatch(
        (0.3, 15.35), 16.9, 0.92,
        boxstyle="round,pad=0.04,rounding_size=0.14",
        facecolor="#0b1120", edgecolor="#38bdf8", linewidth=2.2, zorder=2,
    )
    ax.add_patch(banner)
    ax.text(
        8.75, 15.95,
        "CLOUDTRAIL SENTINEL — Qui utilise quel fichier ? Qui génère quel fichier ? (Ordre 1 à 8)",
        ha="center", va="center", fontsize=15.0, fontweight="bold", color="#f8fafc", zorder=3,
    )
    ax.text(
        8.75, 15.56,
        "Fitah Mehdi & Gammal Oussama (EMSI)  •  Lecture de gauche à droite : ENTRÉE  ➔  CODE PYTHON  ➔  FICHIERS GÉNÉRÉS",
        ha="center", va="center", fontsize=9.8, color="#38bdf8", zorder=3,
    )

    # Legend bar
    leg_y = 14.88
    legend_items = [
        (0.45, "#fef9c3", "#ca8a04", "Fichiers UTILISÉS en entrée"),
        (4.45, "#dbeafe", "#2563eb", "Fichiers de CODE Python (écrits par nous)"),
        (9.55, "#dcfce7", "#16a34a", "Fichiers GÉNÉRÉS automatiquement"),
        (13.85, "#fee2e2", "#dc2626", "Résultat final / Application"),
    ]
    for lx, lfc, lec, ltxt in legend_items:
        sw = mpatches.FancyBboxPatch((lx, leg_y - 0.14), 0.34, 0.28, boxstyle="round,pad=0.02,rounding_size=0.05", facecolor=lfc, edgecolor=lec, lw=1.5, zorder=3)
        ax.add_patch(sw)
        ax.text(lx + 0.46, leg_y, ltxt, ha="left", va="center", fontsize=8.8, fontweight="bold", color="#0f172a", zorder=3)

    # Column headers
    col_step_x = 0.35
    col_in_x, col_in_w = 1.15, 4.45
    col_code_x, col_code_w = 6.35, 5.10
    col_out_x, col_out_w = 12.20, 5.00

    hdr_y = 14.35
    for cx, cw, htxt, hcol in [
        (col_in_x, col_in_w, "1. FICHIERS UTILISÉS (ENTRÉE)", "#a16207"),
        (col_code_x, col_code_w, "2. SCRIPT PYTHON (CODE ÉCRIT)", "#1d4ed8"),
        (col_out_x, col_out_w, "3. FICHIERS GÉNÉRÉS / SORTIE", "#15803d"),
    ]:
        pill = mpatches.FancyBboxPatch((cx, hdr_y - 0.18), cw, 0.36, boxstyle="round,pad=0.02,rounding_size=0.08", facecolor=hcol, edgecolor=hcol, zorder=3)
        ax.add_patch(pill)
        ax.text(cx + cw / 2, hdr_y, htxt, ha="center", va="center", fontsize=9.2, fontweight="bold", color="#ffffff", zorder=4)

    # =========================================================================
    # PHASE A BACKGROUND (STEPS 1 TO 5)
    # =========================================================================
    phase_a_box = mpatches.FancyBboxPatch(
        (0.22, 5.85), 17.08, 8.20,
        boxstyle="round,pad=0.04,rounding_size=0.14",
        facecolor="#eff6ff", edgecolor="#2563eb", linewidth=1.6, linestyle="--", zorder=1,
    )
    ax.add_patch(phase_a_box)
    ax.text(
        0.42, 13.85,
        "PHASE A — PRÉPARATION, ENTRAÎNEMENT & EXAMEN FINAL (exécuté 1 fois hors ligne en ~20 s avec run_pipeline.py)",
        ha="left", va="center", fontsize=9.8, fontweight="bold", color="#1e3a8a", zorder=2,
    )

    # =========================================================================
    # PHASE B BACKGROUND (STEPS 6 TO 8)
    # =========================================================================
    phase_b_box = mpatches.FancyBboxPatch(
        (0.22, 0.30), 17.08, 5.25,
        boxstyle="round,pad=0.04,rounding_size=0.14",
        facecolor="#f0fdf4", edgecolor="#0f766e", linewidth=1.6, linestyle="--", zorder=1,
    )
    ax.add_patch(phase_b_box)
    ax.text(
        0.42, 5.34,
        "PHASE B — APPLICATION EN DIRECT POUR LA PRÉSENTATION (FastAPI + Streamlit — aucun réentraînement, aucun label)",
        ha="left", va="center", fontsize=9.8, fontweight="bold", color="#115e59", zorder=2,
    )

    # Row specs: (step_num, y_bottom, height, in_title, in_lines, code_title, code_lines, out_title, out_lines, out_is_live)
    rows = [
        (
            "1", 12.18, 1.42,
            "Aucune donnée externe requise",
            ["• Simulation 100 % locale (seed = 42)", "• 10 identités fictives sur 14 jours", "• 3 scénarios d'attaque + actions pièges"],
            "src/generate_data.py",
            ["Tâche : Créer les faux logs AWS CloudTrail", "• Génère 8 061 événements réalistes", "• Sépare toujours les réponses dans un autre fichier"],
            "Fichiers générés dans data/ :",
            ["• data/cloudtrail_logs.json (logs bruts, 0 label)", "• data/labels.csv (réponses : 0 normal / 1 attaque)", "• data/samples/ (normal, suspicious, mixed .json)"],
            False,
        ),
        (
            "2", 10.60, 1.38,
            "Fichiers lus depuis Étape 1 :",
            ["• data/cloudtrail_logs.json", "• data/labels.csv"],
            "src/schema.py  +  src/validate_data.py",
            ["Tâche : Vérifier la qualité des logs (Pydantic)", "• Vérifie champs AWS, dates UTC, types", "• Vérifie 0 doublon eventID & 0 label dans le JSON"],
            "Résultat de validation :",
            ["• 8 061 / 8 061 enregistrements VALIDES", "• 0 erreur, 0 doublon, 0 fuite de labels", "• Autorise le passage à l'Étape 3"],
            False,
        ),
        (
            "3", 9.02, 1.38,
            "Fichiers validés (Étape 1) :",
            ["• data/cloudtrail_logs.json", "• data/labels.csv"],
            "src/prepare_data.py",
            ["Tâche : Nettoyer et couper dans le temps", "• Regroupe les sessions AssumedRole par rôle", "• Coupe par jours (anti-fuite) + fenêtres 15 min"],
            "Fichiers générés dans data/ & reports/ :",
            ["• data/train.csv (J1-J8 : pour APPRENDRE)", "• data/validation.csv (J9-J11 : régler seuils)", "• data/test.csv (J12-J14) + dataset_report.md"],
            False,
        ),
        (
            "4", 7.40, 1.42,
            "Fichiers utilisés (PAS test.csv !) :",
            ["• data/train.csv (Jours 1-8)", "• data/validation.csv (Jours 9-11)"],
            "src/train_models.py  (+ features.py & rules.py)",
            ["Tâche : Apprendre la baseline & entraîner l'IA", "• Calcule 19 indicateurs par fenêtre de 15 min", "• Entraîne Isolation Forest, Random Forest & seuils"],
            "Modèles générés dans models/ :",
            ["• baseline.joblib + feature_columns.joblib", "• isolation_forest.joblib (seuil=71) + heuristic (45)", "• random_forest.joblib (seuil=56) + metadata.json"],
            False,
        ),
        (
            "5", 5.98, 1.24,
            "Fichiers utilisés pour l'examen :",
            ["• data/test.csv (J12-J14, jamais vu avant !)", "• Tous les fichiers models/*.joblib"],
            "src/evaluate.py",
            ["Tâche : Noter et comparer les 3 méthodes", "• Compare Règles, Isolation Forest, Random Forest", "• Calcule F1, matrices, faux positifs et délai"],
            "Rapports générés dans reports/ :",
            ["• reports/metrics.json (Règles 0.94 | IF 0.89 | RF 1.0)", "• reports/evaluation_report.md (tableau complet)"],
            False,
        ),
        (
            "6", 3.70, 1.38,
            "Fichiers utilisés en direct :",
            ["• models/*.joblib (déjà entraînés !)", "• reports/metrics.json", "• 1 JSON uploadé (ex: samples/mixed_activity.json)"],
            "src/detector.py  +  api/main.py  (FastAPI)",
            ["Tâche : Analyser un JSON sans réentraîner", "• Valide le JSON -> calcule les 19 variables", "• Expose /health, /models, /metrics, /analyze, /docs"],
            "Réponse API renvoyée en JSON :",
            ["• Liste des fenêtres + alertes (score 0-100)", "• Gravité (Low / Medium / High) + explication", "• Logs CloudTrail bruts liés à chaque alerte"],
            True,
        ),
        (
            "7", 2.12, 1.38,
            "Sources lues par l'interface :",
            ["• Appelle FastAPI (POST /analyze, GET /metrics)", "• Charge data/samples/*.json en 1 clic"],
            "dashboard/app.py  +  .streamlit/config.toml",
            ["Tâche : Afficher le tableau de bord SOC", "• 5 pages : Overview, Analyze Logs, Security Alerts,", "  Model Comparison et About (graphiques Plotly)"],
            "Interface web (http://localhost:8501) :",
            ["• Cartes KPI, chronologie 15 min & filtres", "• Investigation d'alerte + Timeline + Export CSV", "• Comparaison visuelle des 3 méthodes"],
            True,
        ),
        (
            "8", 0.54, 1.38,
            "Vérifie tout le projet :",
            ["• data/* + data/samples/*", "• models/*.joblib + api/main.py"],
            "tests/test_data.py, test_detection.py, test_api.py",
            ["Tâche : Tests automatisés (python -m pytest)", "• Teste Pydantic, anti-fuite, modèles et API", "• + README.md, requirements.txt, rapport/ LaTeX"],
            "Livrables validés & prêts :",
            ["• 17 / 17 tests pytest PASSED", "• Rapport LaTeX + 6 figures + 9 screenshots", "• Projet prêt pour la démonstration EMSI"],
            True,
        ),
    ]

    for step_num, ry, rh, in_t, in_l, code_t, code_l, out_t, out_l, is_live in rows:
        mid_y = ry + rh / 2

        # Step badge circle on far left
        badge_color = "#1d4ed8" if int(step_num) <= 5 else "#0f766e"
        circ = mpatches.Circle((col_step_x + 0.30, mid_y), 0.30, facecolor=badge_color, edgecolor="#0f172a", lw=1.4, zorder=4)
        ax.add_patch(circ)
        ax.text(col_step_x + 0.30, mid_y, step_num, ha="center", va="center", fontsize=12, fontweight="bold", color="#ffffff", zorder=5)

        # Input box (yellow)
        draw_box(ax, col_in_x, ry, col_in_w, rh, in_t, in_l, fc="#fefce8", ec="#ca8a04", title_color="#854d0e")

        # Code box (blue)
        draw_box(ax, col_code_x, ry, col_code_w, rh, code_t, code_l, fc="#dbeafe", ec="#2563eb", title_color="#1e3a8a", mono_title=True)

        # Output box (green for files generated, soft red/rose for live app results)
        out_fc = "#fef2f2" if is_live else "#dcfce7"
        out_ec = "#dc2626" if is_live else "#16a34a"
        out_tc = "#991b1b" if is_live else "#166534"
        draw_box(ax, col_out_x, ry, col_out_w, rh, out_t, out_l, fc=out_fc, ec=out_ec, title_color=out_tc)

        # Horizontal arrows: Input -> Code -> Output
        draw_arrow(ax, col_in_x + col_in_w + 0.04, mid_y, col_code_x - 0.04, mid_y, color="#a16207", label="LIT")
        draw_arrow(ax, col_code_x + col_code_w + 0.04, mid_y, col_out_x - 0.04, mid_y, color="#15803d" if not is_live else "#b91c1c", label="CRÉE" if not is_live else "PRODUIT")

    # Vertical step-order arrows connecting badges 1 -> 2 -> 3 -> 4 -> 5 -> 6 -> 7 -> 8
    for idx in range(len(rows) - 1):
        y_top_center = rows[idx][1] + rows[idx][2] / 2
        y_bot_center = rows[idx + 1][1] + rows[idx + 1][2] / 2
        draw_arrow(ax, col_step_x + 0.30, y_top_center - 0.34, col_step_x + 0.30, y_bot_center + 0.34, color="#334155")

    fig.tight_layout(pad=0.2)
    fig.savefig(OUT_PATH, dpi=200, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"Saved: {OUT_PATH} ({OUT_PATH.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
