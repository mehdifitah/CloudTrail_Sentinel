"""Generate the 17-slide EMSI defense PowerPoint presentation for CloudTrail Sentinel.

Follows the exact plan mandated in the EMSI guidelines (15 to 20 slides maximum):
  1. Title Slide
  2. Plan de la présentation
  3. Introduction
  4. Problématique
  5. Solution proposée
  6. Architecture
  7. Données, Schéma & Préparation anti-fuite
  8. Réalisation & Configuration — Feature Engineering (19 variables)
  9. Réalisation & Configuration — 3 Approches IA & Traçabilité
 10. Résultats — Comparaison Globale (Jeu de Test J12-J14)
 11. Résultats — Matrices de confusion
 12. Résultats — Délai de détection & Faux Positifs par identité
 13. Qualité, Tests (18 pytest) & Répartition des contributions
 14. Limitations & Perspectives
 15. Conclusion
 16. Démonstration en direct (7 minutes) — Aperçu & Scénario
 17. Merci & Questions du Jury
"""

from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

RAPPORT_DIR = Path(__file__).resolve().parent
FIGURES_DIR = RAPPORT_DIR / "figures"
SHOTS_DIR = RAPPORT_DIR / "screenshots"
OUT_PPTX = RAPPORT_DIR / "CloudTrail_Sentinel_Presentation.pptx"

# Dark Cybersecurity Theme Colors
BG_NAVY = RGBColor(11, 17, 32)       # #0B1120
CARD_NAVY = RGBColor(17, 28, 51)     # #111C33
BORDER_BLUE = RGBColor(30, 58, 95)   # #1E3A5F
ACCENT_CYAN = RGBColor(56, 189, 248) # #38BDF8
ACCENT_GREEN = RGBColor(34, 197, 94) # #22C55E
ACCENT_AMBER = RGBColor(245, 158, 11)# #F59E0B
ACCENT_RED = RGBColor(239, 68, 68)   # #EF4444
TEXT_WHITE = RGBColor(248, 250, 252) # #F8FAFC
TEXT_MUTED = RGBColor(148, 163, 184) # #94A3B8
TEXT_LIGHT = RGBColor(226, 232, 240) # #E2E8F0


def set_dark_bg(slide) -> None:
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = BG_NAVY


def add_header_footer(slide, section_tag: str, title: str, slide_num: int, total: int = 17) -> None:
    set_dark_bg(slide)

    # Top accent line
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.08))
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT_CYAN
    bar.line.fill.background()

    # Section tag
    tb_tag = slide.shapes.add_textbox(Inches(0.6), Inches(0.24), Inches(8.0), Inches(0.32))
    p_tag = tb_tag.text_frame.paragraphs[0]
    p_tag.text = section_tag.upper()
    p_tag.font.size = Pt(11)
    p_tag.font.bold = True
    p_tag.font.color.rgb = ACCENT_CYAN

    # Main title
    tb_title = slide.shapes.add_textbox(Inches(0.6), Inches(0.52), Inches(12.1), Inches(0.58))
    p_title = tb_title.text_frame.paragraphs[0]
    p_title.text = title
    p_title.font.size = Pt(26)
    p_title.font.bold = True
    p_title.font.color.rgb = TEXT_WHITE

    # Subtle divider
    div = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.6), Inches(1.16), Inches(12.133), Inches(0.02))
    div.fill.solid()
    div.fill.fore_color.rgb = BORDER_BLUE
    div.line.fill.background()

    # Footer
    tb_foot = slide.shapes.add_textbox(Inches(0.6), Inches(7.05), Inches(9.5), Inches(0.32))
    p_foot = tb_foot.text_frame.paragraphs[0]
    p_foot.text = "CloudTrail Sentinel (Projet 13 EMSI)  •  Fitah Mehdi & Gammal Oussama"
    p_foot.font.size = Pt(10)
    p_foot.font.color.rgb = TEXT_MUTED

    tb_num = slide.shapes.add_textbox(Inches(11.3), Inches(7.05), Inches(1.4), Inches(0.32))
    p_num = tb_num.text_frame.paragraphs[0]
    p_num.text = f"{slide_num} / {total}"
    p_num.alignment = PP_ALIGN.RIGHT
    p_num.font.size = Pt(10)
    p_num.font.bold = True
    p_num.font.color.rgb = ACCENT_CYAN


def add_card(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    title: str,
    bullets: list[str],
    accent: RGBColor = ACCENT_CYAN,
    body_size: int = 14,
) -> None:
    card = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height)
    )
    card.fill.solid()
    card.fill.fore_color.rgb = CARD_NAVY
    card.line.color.rgb = accent
    card.line.width = Pt(1.4)

    tb = slide.shapes.add_textbox(Inches(left + 0.22), Inches(top + 0.16), Inches(width - 0.44), Inches(height - 0.30))
    tf = tb.text_frame
    tf.word_wrap = True

    p0 = tf.paragraphs[0]
    p0.text = title
    p0.font.size = Pt(16)
    p0.font.bold = True
    p0.font.color.rgb = accent
    p0.space_after = Pt(8)

    for b in bullets:
        p = tf.add_paragraph()
        p.text = f"•  {b}"
        p.font.size = Pt(body_size)
        p.font.color.rgb = TEXT_LIGHT
        p.space_after = Pt(6)


def add_picture_fit(slide, img_path: Path, left: float, top: float, max_w: float, max_h: float) -> None:
    """Insert an image preserving aspect ratio centered within (max_w, max_h)."""
    from PIL import Image

    with Image.open(img_path) as im:
        iw, ih = im.size
    ratio = min(max_w / iw, max_h / ih)
    w = iw * ratio
    h = ih * ratio
    x = left + (max_w - w) / 2
    y = top + (max_h - h) / 2
    slide.shapes.add_picture(str(img_path), Inches(x), Inches(y), width=Inches(w), height=Inches(h))


def build_presentation() -> None:
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # -------------------------------------------------------------------------
    # SLIDE 1: TITLE
    # -------------------------------------------------------------------------
    s1 = prs.slides.add_slide(blank)
    set_dark_bg(s1)
    top_bar = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.14))
    top_bar.fill.solid()
    top_bar.fill.fore_color.rgb = ACCENT_CYAN
    top_bar.line.fill.background()

    tb = s1.shapes.add_textbox(Inches(0.9), Inches(1.1), Inches(11.5), Inches(5.4))
    tf = tb.text_frame
    tf.word_wrap = True

    p = tf.paragraphs[0]
    p.text = "ÉCOLE MAROCAINE DES SCIENCES DE L'INGÉNIEUR (EMSI)  •  5ème ANNÉE IIR"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = ACCENT_CYAN
    p.space_after = Pt(18)

    p = tf.add_paragraph()
    p.text = "CloudTrail Sentinel"
    p.font.size = Pt(46)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.space_after = Pt(8)

    p = tf.add_paragraph()
    p.text = "Détection d'Anomalies et de Risques AWS IAM par Intelligence Artificielle"
    p.font.size = Pt(22)
    p.font.color.rgb = ACCENT_CYAN
    p.space_after = Pt(24)

    p = tf.add_paragraph()
    p.text = "Projet 13 — Module : Intelligence Artificielle pour la Cybersécurité"
    p.font.size = Pt(16)
    p.font.color.rgb = TEXT_LIGHT
    p.space_after = Pt(26)

    box = s1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.9), Inches(4.7), Inches(11.5), Inches(1.65))
    box.fill.solid()
    box.fill.fore_color.rgb = CARD_NAVY
    box.line.color.rgb = BORDER_BLUE
    box.line.width = Pt(1.5)
    btf = s1.shapes.add_textbox(Inches(1.2), Inches(4.88), Inches(10.9), Inches(1.3)).text_frame
    btf.word_wrap = True
    bp1 = btf.paragraphs[0]
    bp1.text = "Réalisé par :   Fitah Mehdi   &   Gammal Oussama"
    bp1.font.size = Pt(20)
    bp1.font.bold = True
    bp1.font.color.rgb = TEXT_WHITE
    bp1.space_after = Pt(8)
    bp2 = btf.add_paragraph()
    bp2.text = "Comparaison : Règles heuristiques (Baseline)  •  Isolation Forest (Non supervisé)  •  Random Forest (Supervisé)"
    bp2.font.size = Pt(13)
    bp2.font.color.rgb = TEXT_MUTED
    bp3 = btf.add_paragraph()
    bp3.text = "GitHub : https://github.com/mehdifitah/CloudTrail_Sentinel   |   Soutenance : Décembre 2026"
    bp3.font.size = Pt(12)
    bp3.font.color.rgb = ACCENT_CYAN

    # -------------------------------------------------------------------------
    # SLIDE 2: PLAN
    # -------------------------------------------------------------------------
    s2 = prs.slides.add_slide(blank)
    add_header_footer(s2, "Sommaire", "Plan de la présentation", 2)
    add_card(
        s2, 0.6, 1.5, 5.9, 5.1, "Partie 1 — Cadrage & Conception",
        [
            "1. Introduction : enjeux sécurité Cloud & AWS IAM",
            "2. Problématique : faux positifs, data leakage, explicabilité",
            "3. Solution proposée : CloudTrail Sentinel",
            "4. Architecture globale & choix technologiques",
            "5. Réalisation & configuration : données, 19 features, 3 modèles",
        ],
        ACCENT_CYAN, 15,
    )
    add_card(
        s2, 6.8, 1.5, 5.9, 5.1, "Partie 2 — Résultats & Démonstration",
        [
            "6. Résultats expérimentaux sur le jeu de test (Jours 12–14)",
            "7. Analyse des erreurs, faux positifs et délai de détection",
            "8. Qualité logicielle (18 tests pytest) & répartition du binôme",
            "9. Limitations honnêtes & perspectives d'évolution",
            "10. Conclusion & Démonstration en direct (7 minutes)",
        ],
        ACCENT_GREEN, 15,
    )

    # -------------------------------------------------------------------------
    # SLIDE 3: INTRODUCTION
    # -------------------------------------------------------------------------
    s3 = prs.slides.add_slide(blank)
    add_header_footer(s3, "1. Introduction", "Sécurité Cloud : pourquoi surveiller AWS CloudTrail et IAM ?", 3)
    add_card(
        s3, 0.6, 1.5, 6.0, 5.1, "AWS IAM : le nouveau périmètre de sécurité",
        [
            "Dans le cloud, l'identité (utilisateurs, rôles, clés d'accès) remplace le pare-feu réseau traditionnel.",
            "Une clé compromise ou une politique sur-privilégiée donne un accès direct aux ressources critiques.",
            "AWS CloudTrail enregistre chaque appel API et connexion console au format JSON structuré.",
            "Champs clés : eventTime, eventName, userIdentity, sourceIPAddress, awsRegion, errorCode, readOnly.",
        ],
        ACCENT_CYAN, 14,
    )
    add_card(
        s3, 6.85, 1.5, 5.88, 5.1, "Objectif du Projet 13 — CloudTrail Sentinel",
        [
            "Construire une application locale de détection d'anomalies IAM sur des journaux CloudTrail synthétiques.",
            "Aucune cible tierce, aucun compte AWS payant, aucune attaque réelle : simulation 100 % contrôlée.",
            "Comparer rigoureusement une baseline par règles à deux modèles ML (Isolation Forest & Random Forest).",
            "Offrir une sortie explicable, une chronologie d'investigation et un journal d'audit persistant.",
        ],
        ACCENT_GREEN, 14,
    )

    # -------------------------------------------------------------------------
    # SLIDE 4: PROBLÉMATIQUE
    # -------------------------------------------------------------------------
    s4 = prs.slides.add_slide(blank)
    add_header_footer(s4, "2. Problématique", "Quatre défis majeurs de la détection d'anomalies IAM", 4)
    add_card(
        s4, 0.6, 1.5, 5.9, 2.45, "1. Actions légitimes vs attaques similaires",
        [
            "AttachUserPolicy, CreateAccessKey ou une nouvelle IP sont aussi utilisés par des admins légitimes.",
            "Des règles trop strictes génèrent de faux positifs (fatigue d'alerte SOC).",
        ],
        ACCENT_AMBER, 13,
    )
    add_card(
        s4, 6.8, 1.5, 5.9, 2.45, "2. Fort déséquilibre de classes (>95 % bénin)",
        [
            "Dans nos logs, 95,16 % des événements sont normaux et seulement 4,84 % malveillants.",
            "L'exactitude seule ne suffit pas : il faut mesurer Précision, Rappel, F1, FPR et délai.",
        ],
        ACCENT_RED, 13,
    )
    add_card(
        s4, 0.6, 4.2, 5.9, 2.45, "3. Risque de fuite de données (Data Leakage)",
        [
            "Un split aléatoire divise un même incident entre Train et Test et gonfle faussement les scores.",
            "Les profils normaux (baselines) ne doivent jamais voir les données de Test.",
        ],
        ACCENT_CYAN, 13,
    )
    add_card(
        s4, 6.8, 4.2, 5.9, 2.45, "4. Besoin d'explicabilité & de traçabilité",
        [
            "Un analyste SOC doit comprendre POURQUOI une alerte est levée (IP, heure, échecs, appels API).",
            "Chaque analyse et décision doit être tracée dans un journal d'audit vérifiable.",
        ],
        ACCENT_GREEN, 13,
    )

    # -------------------------------------------------------------------------
    # SLIDE 5: SOLUTION PROPOSÉE
    # -------------------------------------------------------------------------
    s5 = prs.slides.add_slide(blank)
    add_header_footer(s5, "3. Solution proposée", "CloudTrail Sentinel : approche hybride et explicable", 5)
    add_card(
        s5, 0.6, 1.5, 3.85, 5.1, "3 Scénarios IAM simulés",
        [
            "Élévation de privilèges : attachements de politiques Admin, PutUserPolicy, CreatePolicyVersion.",
            "Identifiants compromis : IP/région/heure inhabituelles, rafale AccessDenied et énumération.",
            "Persistance & évasion : création d'utilisateur/clé porte dérobée + StopLogging / DeleteTrail.",
            "Mélangés à des actions bénignes réalistes (rotations de clés, travel IPs, maintenances).",
        ],
        ACCENT_RED, 13,
    )
    add_card(
        s5, 4.72, 1.5, 3.85, 5.1, "3 Méthodes comparées",
        [
            "Règles heuristiques (Baseline) : 11 signaux pondérés transparents (score 0–100).",
            "Isolation Forest (Non supervisé) : entraîné uniquement sur les fenêtres bénignes.",
            "Random Forest (Supervisé) : classifieur pondéré sur fenêtres étiquetées.",
            "Seuils optimisés sur la Validation uniquement (jamais sur le Test).",
        ],
        ACCENT_CYAN, 13,
    )
    add_card(
        s5, 8.85, 1.5, 3.88, 5.1, "Produit SOC complet",
        [
            "Moteur partagé (detector.py) sans réentraînement à l'inférence.",
            "API FastAPI : /health, /models, /metrics, /analyze, /audit-logs + Swagger /docs.",
            "Dashboard Streamlit + Plotly (5 pages, timeline, JSON brut, export CSV).",
            "Traçabilité persistante dans logs/audit_log.jsonl.",
        ],
        ACCENT_GREEN, 13,
    )

    # -------------------------------------------------------------------------
    # SLIDE 6: ARCHITECTURE
    # -------------------------------------------------------------------------
    s6 = prs.slides.add_slide(blank)
    add_header_footer(s6, "4. Architecture", "Pipeline complet : de l'ingestion JSON au tableau de bord SOC", 6)
    add_picture_fit(s6, FIGURES_DIR / "fig1_architecture.png", 0.5, 1.35, 12.3, 4.45)
    add_card(
        s6, 0.6, 5.9, 12.13, 0.95, "Garantie clé d'architecture",
        [
            "Un seul pipeline de prétraitement et d'extraction (prepare_data.py + features.py + detector.py) partagé entre entraînement hors ligne et inférence en direct (FastAPI / Streamlit).",
        ],
        ACCENT_CYAN, 13,
    )

    # -------------------------------------------------------------------------
    # SLIDE 7: DONNÉES & ANTI-FUITE
    # -------------------------------------------------------------------------
    s7 = prs.slides.add_slide(blank)
    add_header_footer(s7, "5. Réalisation & Configuration — Données", "Corpus synthétique validé (Pydantic) et splits chronologiques", 7)
    add_picture_fit(s7, FIGURES_DIR / "fig2_dataset_distribution.png", 0.55, 1.35, 12.2, 4.1)
    add_card(
        s7, 0.6, 5.55, 12.13, 1.3, "Règles de qualité & licence",
        [
            "8 061 événements (14 j, 10 identités) • Validation Pydantic : 8 061/8 061 valides, 0 doublon, 0 label dans cloudtrail_logs.json.",
            "Splits chronologiques stricts : Train J1–J8 (4 682) | Val J9–J11 (1 215) | Test J12–J14 (2 164) — 0 incident à cheval.",
            "Données synthétiques locales (RFC 5737, schéma AWS CloudTrail, licence MIT) + 4 fichiers démo indépendants dans data/samples/.",
        ],
        ACCENT_AMBER, 12,
    )

    # -------------------------------------------------------------------------
    # SLIDE 8: FEATURE ENGINEERING
    # -------------------------------------------------------------------------
    s8 = prs.slides.add_slide(blank)
    add_header_footer(s8, "5. Réalisation & Configuration — Features", "Normalisation, fenêtres de 15 min et 19 variables comportementales", 8)
    add_card(
        s8, 0.6, 1.45, 5.1, 5.3, "Extraction comportementale anti-fuite",
        [
            "Normalisation des sessions AssumedRole (ex. ci-deploy-role/github-actions-412 → ci-deploy-role).",
            "Agrégation par (identité, fenêtre de 15 minutes UTC) : 3 853 fenêtres au total.",
            "Baseline apprise uniquement sur les événements bénins du Train (+ fallback pour identité inédite).",
            "19 variables : volume & z-score, échecs AccessDenied, écritures IAM/Admin, altération CloudTrail, IP/région/client/horaires inhabituels.",
            "Aucune colonne label / scenario_id / instance_id / eventID dans les features.",
        ],
        ACCENT_CYAN, 13,
    )
    add_picture_fit(s8, FIGURES_DIR / "fig6_feature_importance.png", 5.9, 1.5, 6.85, 5.2)

    # -------------------------------------------------------------------------
    # SLIDE 9: MODÈLES & CONFIGURATION
    # -------------------------------------------------------------------------
    s9 = prs.slides.add_slide(blank)
    add_header_footer(s9, "5. Réalisation & Configuration — Modèles & API", "Configuration des 3 détecteurs et persistance (joblib)", 9)
    add_card(
        s9, 0.6, 1.45, 3.85, 3.55, "Règles heuristiques",
        [
            "11 règles pondérées (ex. StopLogging +45, AdminPolicy +35, AccessDenied +28).",
            "Score borné sur [0, 100] → Low / Medium / High.",
            "Seuil calibré sur Validation : 45,0.",
        ],
        ACCENT_CYAN, 13,
    )
    add_card(
        s9, 4.72, 1.45, 3.85, 3.55, "Isolation Forest",
        [
            "n_estimators=200, contamination=0.02, seed=42.",
            "Entraîné uniquement sur les 2 220 fenêtres bénignes du Train (+ StandardScaler).",
            "Scaling P5–P99 vers [0, 100] • Seuil Val : 71,0.",
        ],
        ACCENT_AMBER, 13,
    )
    add_card(
        s9, 8.85, 1.45, 3.88, 3.55, "Random Forest",
        [
            "n_estimators=200, max_depth=8, class_weight='balanced', seed=42.",
            "Entraîné sur 2 248 fenêtres étiquetées du Train.",
            "Score = proba malveillante × 100 • Seuil Val : 56,0.",
        ],
        ACCENT_GREEN, 13,
    )
    add_card(
        s9, 0.6, 5.2, 12.13, 1.55, "Déploiement local & Traçabilité",
        [
            "Artefacts sauvegardés dans models/ (baseline.joblib, feature_columns.joblib, isolation_forest.joblib, random_forest.joblib, heuristic_config.joblib).",
            "FastAPI (uvicorn api.main:app) trace chaque analyse dans logs/audit_log.jsonl et l'expose sur GET /audit-logs.",
        ],
        BORDER_BLUE, 13,
    )

    # -------------------------------------------------------------------------
    # SLIDE 10: RÉSULTATS — COMPARAISON GLOBALE
    # -------------------------------------------------------------------------
    s10 = prs.slides.add_slide(blank)
    add_header_footer(s10, "6. Résultats", "Performances sur le jeu de test intact (Jours 12–14 : 985 fenêtres)", 10)
    add_picture_fit(s10, FIGURES_DIR / "fig3_model_comparison.png", 0.6, 1.35, 12.1, 4.15)
    add_card(
        s10, 0.6, 5.6, 12.13, 1.25, "Synthèse chiffrée (reports/metrics.json)",
        [
            "Règles heuristiques (seuil 45) : Acc = 0,9980 | Préc = 0,8824 | Rappel = 1,0000 | F1 = 0,9375 | FPR = 0,0021 | 9/9 incidents (8,54 min).",
            "Isolation Forest (seuil 71) : Acc = 0,9970 | Préc = 1,0000 | Rappel = 0,8000 | F1 = 0,8889 | FPR = 0,0000 | 9/9 incidents (13,54 min).",
            "Random Forest (seuil 56) : Acc = 1,0000 | Préc = 1,0000 | Rappel = 1,0000 | F1 = 1,0000 | FPR = 0,0000 | 9/9 incidents (8,54 min).",
        ],
        ACCENT_GREEN, 12,
    )

    # -------------------------------------------------------------------------
    # SLIDE 11: RÉSULTATS — MATRICES DE CONFUSION
    # -------------------------------------------------------------------------
    s11 = prs.slides.add_slide(blank)
    add_header_footer(s11, "6. Résultats — Analyse des erreurs", "Matrices de confusion (970 fenêtres bénignes, 15 malveillantes)", 11)
    add_picture_fit(s11, FIGURES_DIR / "fig4_confusion_matrices.png", 0.55, 1.45, 12.2, 3.85)
    add_card(
        s11, 0.6, 5.45, 12.13, 1.4, "Interprétation des erreurs",
        [
            "Règles heuristiques : 2 faux positifs sur alice.admin (opérations légitimes UpdateTrail / connexion distante).",
            "Isolation Forest : 0 faux positif mais 3 faux négatifs sur des fenêtres secondaires moins intenses (les 9 incidents restent détectés !).",
            "Random Forest : apprend les combinaisons multi-variables pour distinguer la maintenance légitime des vraies attaques.",
        ],
        ACCENT_CYAN, 13,
    )

    # -------------------------------------------------------------------------
    # SLIDE 12: RÉSULTATS — DÉLAI & FPR PAR IDENTITÉ
    # -------------------------------------------------------------------------
    s12 = prs.slides.add_slide(blank)
    add_header_footer(s12, "6. Résultats — Métriques Cybersécurité", "Délai de détection par incident et FPR par identité", 12)
    add_picture_fit(s12, FIGURES_DIR / "fig5_detection_delay_and_fpr.png", 0.55, 1.4, 12.2, 4.1)
    add_card(
        s12, 0.6, 5.6, 12.13, 1.25, "Points clés d'évaluation",
        [
            "Rappel par scénario : 3/3 (100 %) sur privilege_escalation, compromised_credentials et persistence_defense_evasion pour les 3 méthodes (0 incident manqué).",
            "Délai calculé du 1er événement malveillant à la fin de la 1re fenêtre de 15 min alertée : 8,54 min (Règles & RF) vs 13,54 min (Isolation Forest).",
        ],
        ACCENT_AMBER, 13,
    )

    # -------------------------------------------------------------------------
    # SLIDE 13: TESTS & RÉPARTITION DES CONTRIBUTIONS
    # -------------------------------------------------------------------------
    s13 = prs.slides.add_slide(blank)
    add_header_footer(s13, "Qualité & Organisation", "18 tests automatisés (pytest) & Répartition du binôme", 13)
    add_card(
        s13, 0.6, 1.45, 5.85, 5.3, "Validation logicielle (18 / 18 tests pytest OK)",
        [
            "tests/test_data.py (6 tests) : schéma Pydantic, unicité eventID, 0 label dans JSON brut, isolation des splits, reproductibilité, 4 démos valides.",
            "tests/test_detection.py (7 tests) : normalisation AssumedRole, anti-fuite FEATURE_COLUMNS, identité inédite, chargement joblib, format alertes.",
            "tests/test_api.py (5 tests) : /health, /models, /metrics, /analyze sur 3 méthodes, erreurs 400/422/503 et traçabilité /audit-logs.",
            "Exécution reproductible en 1 commande : python run_pipeline.py.",
        ],
        ACCENT_GREEN, 13,
    )
    add_card(
        s13, 6.75, 1.45, 5.98, 5.3, "Répartition des contributions (S1 – S9)",
        [
            "Fitah Mehdi : 3 scénarios IAM & generate_data.py (S1–S2), règles heuristiques rules.py (S3), Random Forest (S5), Backend FastAPI + journal d'audit api/main.py & detector.py (S6), évaluation evaluate.py & tests API (S8–S9).",
            "Gammal Oussama : schéma Pydantic schema.py & validate_data.py (S1–S2), splits anti-fuite prepare_data.py & features.py (S3–S4), Isolation Forest & calibration seuils train_models.py (S5), Dashboard Streamlit/Plotly dashboard/app.py (S7), tests données/détection, rapport & slides (S8–S9).",
        ],
        ACCENT_CYAN, 13,
    )

    # -------------------------------------------------------------------------
    # SLIDE 14: LIMITATIONS
    # -------------------------------------------------------------------------
    s14 = prs.slides.add_slide(blank)
    add_header_footer(s14, "7. Limitations", "Limites honnêtes et perspectives d'évolution", 14)
    add_card(
        s14, 0.6, 1.5, 5.9, 5.15, "Limitations actuelles",
        [
            "Données synthétiques : ne prouvent pas une généralisation directe en production AWS réelle (services bien plus variés, SSO fédéré, bruit opérationnel).",
            "Latence structurelle : les fenêtres fixes de 15 minutes imposent jusqu'à 15 min avant d'émettre une alerte.",
            "Volume du jeu de test : 9 incidents sur 3 jours (chaque incident pèse lourd en pourcentage).",
            "Couverture : ciblé IAM / CloudTrail (exfiltration S3 silencieuse ou compromission KMS hors périmètre).",
        ],
        ACCENT_RED, 14,
    )
    add_card(
        s14, 6.8, 1.5, 5.9, 5.15, "Perspectives d'amélioration",
        [
            "Passer à des fenêtres glissantes (pas de 1 à 5 minutes) pour réduire le délai moyen de détection.",
            "Combiner Isolation Forest (détection zero-day) + Random Forest (haute précision) dans un score hybride.",
            "Ajouter des explications locales SHAP pour quantifier la contribution de chaque variable.",
            "Tester le pipeline sur des corpus CloudTrail publics réels (flaws.cloud, Stratus Red Team).",
        ],
        ACCENT_CYAN, 14,
    )

    # -------------------------------------------------------------------------
    # SLIDE 15: CONCLUSION
    # -------------------------------------------------------------------------
    s15 = prs.slides.add_slide(blank)
    add_header_footer(s15, "8. Conclusion", "Bilan du projet CloudTrail Sentinel", 15)
    add_card(
        s15, 0.6, 1.55, 12.13, 5.05, "Ce que nous retenons",
        [
            "Application complète, reproductible et testée (18 tests pytest) construite de bout en bout sans compte AWS payant.",
            "Méthodologie anti-fuite rigoureuse : validation Pydantic, labels séparés, découpage chronologique strict et baseline apprise uniquement sur les données bénignes d'entraînement.",
            "Complémentarité prouvée des trois méthodes : Règles heuristiques (transparence), Isolation Forest (détection sans labels malveillants), Random Forest (meilleur compromis précision/rappel).",
            "Restitution opérationnelle prête pour un analyste SOC : API FastAPI tracée (logs/audit_log.jsonl), dashboard Streamlit sombre, chronologie d'événements et export CSV.",
        ],
        ACCENT_GREEN, 16,
    )

    # -------------------------------------------------------------------------
    # SLIDE 16: DÉMONSTRATION (7 MINUTES)
    # -------------------------------------------------------------------------
    s16 = prs.slides.add_slide(blank)
    add_header_footer(s16, "9. Démonstration en direct (7 minutes)", "Scénario live sur entrées nouvelles (jamais vues à l'entraînement)", 16)
    add_picture_fit(s16, SHOTS_DIR / "03_overview_dashboard.png", 0.55, 1.4, 6.0, 3.6)
    add_picture_fit(s16, SHOTS_DIR / "06_alert_event_timeline.png", 6.75, 1.4, 6.0, 3.6)
    add_card(
        s16, 0.6, 5.15, 12.13, 1.7, "Étapes de la démo live (7 min)",
        [
            "1) Swagger FastAPI (/docs) → /health, /models, /metrics, /analyze, /audit-logs   |   2) Importer normal_activity.json → 0 alerte (RF/IF).",
            "3) Importer privilege_escalation_demo.json puis mixed_activity.json → comparer Règles, Isolation Forest et Random Forest.",
            "4) Explorer Overview + Security Alerts (chronologie API, explication, JSON brut, CSV) + ouvrir le Journal d'Audit (/audit-logs).",
        ],
        ACCENT_CYAN, 13,
    )

    # -------------------------------------------------------------------------
    # SLIDE 17: MERCI / QUESTIONS
    # -------------------------------------------------------------------------
    s17 = prs.slides.add_slide(blank)
    set_dark_bg(s17)
    bar17 = s17.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.14))
    bar17.fill.solid()
    bar17.fill.fore_color.rgb = ACCENT_GREEN
    bar17.line.fill.background()

    tb17 = s17.shapes.add_textbox(Inches(1.0), Inches(2.0), Inches(11.333), Inches(3.8))
    tf17 = tb17.text_frame
    tf17.word_wrap = True
    p = tf17.paragraphs[0]
    p.text = "Merci pour votre attention !"
    p.alignment = PP_ALIGN.CENTER
    p.font.size = Pt(44)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.space_after = Pt(18)

    p = tf17.add_paragraph()
    p.text = "Passons à la démonstration en direct & aux questions du jury"
    p.alignment = PP_ALIGN.CENTER
    p.font.size = Pt(22)
    p.font.color.rgb = ACCENT_CYAN
    p.space_after = Pt(30)

    p = tf17.add_paragraph()
    p.text = "Fitah Mehdi  &  Gammal Oussama  •  EMSI — Projet 13 : CloudTrail Sentinel"
    p.alignment = PP_ALIGN.CENTER
    p.font.size = Pt(15)
    p.font.color.rgb = TEXT_LIGHT
    p.space_after = Pt(10)

    p = tf17.add_paragraph()
    p.text = "https://github.com/mehdifitah/CloudTrail_Sentinel"
    p.alignment = PP_ALIGN.CENTER
    p.font.size = Pt(14)
    p.font.color.rgb = ACCENT_GREEN

    prs.save(OUT_PPTX)
    print(f"Saved presentation: {OUT_PPTX} ({len(prs.slides)} slides, {OUT_PPTX.stat().st_size} bytes)")


if __name__ == "__main__":
    build_presentation()
