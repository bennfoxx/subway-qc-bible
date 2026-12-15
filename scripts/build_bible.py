#!/usr/bin/env python3
"""
Builds encrypted AES-256-GCM vaults for the GitHub Pages Subway QC Bible
and regenerates the self-contained offline SUBWAY_QC_BIBLE_MASTER.html.
"""
import base64
import csv
import gzip
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO_ROOT = Path(__file__).resolve().parent.parent
CACHE_FILE = REPO_ROOT / ".cache" / "extracted_frameio_and_images.json"
SOURCE_BIBLE_DIR = Path("/Users/benfox/Downloads/SUBWAY_QC_BIBLE")
STANDALONE_HTML_OUT = SOURCE_BIBLE_DIR / "SUBWAY_QC_BIBLE_MASTER.html"
CORE_VAULT_OUT = REPO_ROOT / "assets" / "vault-core.enc.json"
GUIDES_VAULT_OUT = REPO_ROOT / "assets" / "vault-guides.enc.json"

PBKDF2_ITERATIONS = 210_000


def read_csv_rows(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def encrypt_payload(obj: dict, password_norm: str) -> dict:
    raw_json = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    gz_bytes = gzip.compress(raw_json, compresslevel=6)
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac(
        "sha256",
        password_norm.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=32,
    )
    ct = AESGCM(key).encrypt(iv, gz_bytes, None)
    return {
        "v": 2,
        "kdf": "PBKDF2-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "cipher": "AES-256-GCM",
        "compression": "gzip",
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }


def build_core_and_guides(password_norm: str) -> tuple[dict, dict]:
    cache = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
    images = cache["images"]
    repo_folders = cache["REPO_FOLDERS"]
    repo_by_rel = cache["REPO_BY_REL"]
    repo_by_name = cache["REPO_BY_NAME"]
    repo_by_adid = cache["REPO_BY_ADID"]

    cat_data = read_csv_rows(SOURCE_BIBLE_DIR / "09_CATALOG_AND_RELATIONS" / "SUBWAY_ASSET_CATALOG.csv")
    rel_data = read_csv_rows(SOURCE_BIBLE_DIR / "09_CATALOG_AND_RELATIONS" / "SUBWAY_SPOT_RELATIONS_MATRIX.csv")
    seq_data = read_csv_rows(SOURCE_BIBLE_DIR / "09_CATALOG_AND_RELATIONS" / "SUBWAY_PRPROJ_SEQUENCE_CORRELATION.csv")

    master_md = (SOURCE_BIBLE_DIR / "SUBWAY_QC_BIBLE_MASTER.md").read_text(encoding="utf-8")
    captions_md = (SOURCE_BIBLE_DIR / "03_LEGAL_AND_CAPTIONS" / "CAPTION_AND_LEGAL_SPECS.md").read_text(encoding="utf-8")
    ps_md = (SOURCE_BIBLE_DIR / "07_PHOTOSHOP_SUB_MASKING" / "PHOTOSHOP_SUB_MASKING_QC_GUIDE.md").read_text(encoding="utf-8")
    how_txt = (SOURCE_BIBLE_DIR / "07_PHOTOSHOP_SUB_MASKING" / "HOW_TO_USE.txt").read_text(encoding="utf-8")

    # Derive Frame.io Share root URL dynamically from cached folder URLs (no hardcoded share ID in repo)
    sample_folder_url = repo_folders["00_BRAND GUIDELINE"]["frameUrl"]
    master_share_url = sample_folder_url.rsplit("/", 1)[0] + "/"

    docs = [
        {
            "id": "master",
            "filename": "SUBWAY_QC_BIBLE_MASTER.md",
            "relPath": "SUBWAY_QC_BIBLE_MASTER.md",
            "folder": "ROOT",
            "summary": "Master Pipeline, Placement & Portals",
            "frameUrl": master_share_url,
            "isPlainText": False,
            "content": master_md,
        },
        {
            "id": "captions",
            "filename": "CAPTION_AND_LEGAL_SPECS.md",
            "relPath": "03_LEGAL_AND_CAPTIONS/CAPTION_AND_LEGAL_SPECS.md",
            "folder": "03_LEGAL_AND_CAPTIONS",
            "summary": "Typography, Monotype, LKFS & Legal Zones",
            "frameUrl": (repo_by_rel.get("03_LEGAL_AND_CAPTIONS/CAPTION_AND_LEGAL_SPECS.md") or {}).get("frameUrl", ""),
            "isPlainText": False,
            "content": captions_md,
        },
        {
            "id": "photoshop",
            "filename": "PHOTOSHOP_SUB_MASKING_QC_GUIDE.md",
            "relPath": "07_PHOTOSHOP_SUB_MASKING/PHOTOSHOP_SUB_MASKING_QC_GUIDE.md",
            "folder": "07_PHOTOSHOP_SUB_MASKING",
            "summary": "v3.1 Zero-Admin Sub Masking SOP",
            "frameUrl": (repo_by_rel.get("07_PHOTOSHOP_SUB_MASKING/PHOTOSHOP_SUB_MASKING_QC_GUIDE.md") or {}).get("frameUrl", ""),
            "isPlainText": False,
            "content": ps_md,
        },
        {
            "id": "howtouse",
            "filename": "HOW_TO_USE.txt",
            "relPath": "07_PHOTOSHOP_SUB_MASKING/HOW_TO_USE.txt",
            "folder": "07_PHOTOSHOP_SUB_MASKING",
            "summary": "1-Page Artist Quick-Start Card",
            "frameUrl": (repo_by_rel.get("07_PHOTOSHOP_SUB_MASKING/HOW_TO_USE.txt") or {}).get("frameUrl", ""),
            "isPlainText": True,
            "content": how_txt,
        },
    ]

    # Collect portal entries dynamically from relData + known master share
    portal_urls = {}
    for r in rel_data:
        camp = r.get("Campaign", "")
        u = r.get("Deliverables_Portal_URL", "")
        if camp and u and camp not in portal_urls:
            portal_urls[camp] = u

    # Parse passwords/URLs/masters for portals from master_md table so zero secrets/IDs are hardcoded here
    portal_pws = {}
    portal_masters = {}
    for line in master_md.splitlines():
        if line.startswith("| **`4for699`**"):
            parts = [p.strip() for p in line.split("|")]
            portal_pws["4for699"] = parts[4].strip("` ")
            portal_masters["4for699"] = parts[5].replace("`", "")
        elif line.startswith("| **`BOGO`**"):
            parts = [p.strip() for p in line.split("|")]
            portal_pws["BOGO"] = parts[4].strip("` ")
            portal_masters["BOGO"] = parts[5].replace("`", "")
        elif line.startswith("| **`Chicken Enchiladas`**"):
            parts = [p.strip() for p in line.split("|")]
            portal_pws["Chicken Enchilada"] = parts[4].strip("` ")
            portal_masters["Chicken Enchilada"] = parts[5].replace("`", "")

    portals = [
        {
            "tag": "Master Repo",
            "badgeClass": "green",
            "name": "Subway QC Bible (Frame.io)",
            "jobCode": "Folders 00–09 (126 raw assets)",
            "masters": "All Brand Books, ProRes Builds, Visual Guides & CSVs",
            "password": password_norm,
            "url": master_share_url,
        },
        {
            "tag": "$6.99 Footlong",
            "badgeClass": "yellow",
            "name": "4for699 Deliverables",
            "jobCode": "Job: SUB_12579933",
            "masters": portal_masters.get("4for699", ""),
            "password": portal_pws.get("4for699", password_norm),
            "url": portal_urls.get("4for699", ""),
        },
        {
            "tag": "BOGO Footlong",
            "badgeClass": "yellow",
            "name": "BOGO Deliverables",
            "jobCode": "Job: SUB_12575933",
            "masters": portal_masters.get("BOGO", ""),
            "password": portal_pws.get("BOGO", ""),
            "url": portal_urls.get("BOGO", ""),
        },
        {
            "tag": "Fritos FCE",
            "badgeClass": "blue",
            "name": "Chicken Enchiladas",
            "jobCode": "Job: SUB_12558421",
            "masters": portal_masters.get("Chicken Enchilada", ""),
            "password": portal_pws.get("Chicken Enchilada", ""),
            "url": portal_urls.get("Chicken Enchilada", ""),
        },
    ]

    folder_cards = [
        {
            "folder": "00_BRAND GUIDELINE",
            "frameUrl": repo_folders["00_BRAND GUIDELINE"]["frameUrl"],
            "purpose": "Official 136-page Subway Studio S Brand Book (logotypes, clear space, color rules).",
            "highlights": [{"token": "00_BRAND GUIDELINE/3_Legacy_Subway_BrandGuidelines_05_03_2021 (1).pdf", "label": "Brand Guidelines PDF (136 pp.)"}],
        },
        {
            "folder": "01_FONT",
            "frameUrl": repo_folders["01_FONT"]["frameUrl"],
            "purpose": "Offline backups (primary licensed Subway Sans & Proxima Nova live in Monotype accounts).",
            "highlights": [
                {"token": "01_FONT/national2", "label": "national2/ (64 OTFs)"},
                {"token": "01_FONT/SubSansTrial.zip", "label": "SubSansTrial.zip (Backup)"},
            ],
        },
        {
            "folder": "02_COLORS",
            "frameUrl": repo_folders["02_COLORS"]["frameUrl"],
            "purpose": "Official Subway RGB / HEX / CMYK / PMS color swatches & contrast pairings.",
            "highlights": [{"token": "02_COLORS/Subway Colors.png", "label": "Subway Colors.png"}],
        },
        {
            "folder": "03_LEGAL_AND_CAPTIONS",
            "frameUrl": repo_folders["03_LEGAL_AND_CAPTIONS"]["frameUrl"],
            "purpose": "Premiere Pro caption rules (Proxima Nova Bold 64), Monotype notes, loudness split & legal PSDs.",
            "highlights": [
                {"token": "03_LEGAL_AND_CAPTIONS/CAPTION_AND_LEGAL_SPECS.md", "label": "Read Captions & Legal SOP"},
                {"token": "03_LEGAL_AND_CAPTIONS/Subway_Legal_StopMotion2_004_social699.psd", "label": "Social 699 Legal PSD"},
            ],
        },
        {
            "folder": "04_LOGO",
            "frameUrl": repo_folders["04_LOGO"]["frameUrl"],
            "purpose": "Master vector (.ai) & high-res raster (7200×4010 PNG) Subway logotypes and Choice Marks.",
            "highlights": [
                {"token": "04_LOGO/Logos.ai", "label": "Logos.ai"},
                {"token": "04_LOGO/Subway-logo.png", "label": "Subway-logo.png"},
            ],
        },
        {
            "folder": "05_ANIMATIONS",
            "frameUrl": repo_folders["05_ANIMATIONS"]["frameUrl"],
            "purpose": "38 ProRes 4444 (12-bit alpha, 23.976 fps) graphic overlays + 2 collected AE source zips.",
            "highlights": [
                {"token": "05_ANIMATIONS/01_Logos/BUILD_SWEatFresh_Endcard_CenterEatFresh_BiggerLogo_withoutR_01.mov", "label": "Master Endcard MOV"},
                {"token": "05_ANIMATIONS/01_Logos/FrontCard_SW-Icon-Matte-01_021.mov", "label": "FrontCard Wipe MOV"},
                {"token": "05_ANIMATIONS/06_699/02_4for699/BUILD_4for699_9x16.mov", "label": "4for699 9x16 MOV"},
            ],
        },
        {
            "folder": "06_SHIPPED_SPOTS",
            "frameUrl": repo_folders["06_SHIPPED_SPOTS"]["frameUrl"],
            "purpose": "48 final unslated 360f (15.015s) H.264 MP4 deliverables filed by Campaign / Ratio.",
            "highlights": [
                {"token": "06_SHIPPED_SPOTS/4for699", "label": "4for699/ (16)"},
                {"token": "06_SHIPPED_SPOTS/BOGO", "label": "BOGO/ (16)"},
                {"token": "06_SHIPPED_SPOTS/Chicken Enchilada", "label": "Chicken Enchilada/ (16)"},
            ],
        },
        {
            "folder": "07_PHOTOSHOP_SUB_MASKING",
            "frameUrl": repo_folders["07_PHOTOSHOP_SUB_MASKING"]["frameUrl"],
            "purpose": "v3.1 zero-admin Photoshop 2025–2026 Batch Select Subject & Matte Exporter suite.",
            "highlights": [
                {"token": "07_PHOTOSHOP_SUB_MASKING/PHOTOSHOP_SUB_MASKING_QC_GUIDE.md", "label": "Read v3.1 SOP"},
                {"token": "07_PHOTOSHOP_SUB_MASKING/HOW_TO_USE.txt", "label": "Quick-Start Card"},
                {"token": "07_PHOTOSHOP_SUB_MASKING/StopMotion_Subject_Tracker.zip", "label": "Download v3.1 .zip"},
            ],
        },
        {
            "folder": "08_QC_PLACEMENT_GUIDES",
            "frameUrl": repo_folders["08_QC_PLACEMENT_GUIDES"]["frameUrl"],
            "purpose": "16 annotated multi-ratio visual placement guides, slating board & 2 animation contact sheets.",
            "highlights": [
                {"token": "08_QC_PLACEMENT_GUIDES/FINISHING_AND_SLATES_REFERENCE.png", "label": "Finishing & Slates Board"},
                {"token": "08_QC_PLACEMENT_GUIDES/Endcard_Placement_All_Ratios_4Up.png", "label": "Endcard 4-Up Guide"},
            ],
        },
        {
            "folder": "09_CATALOG_AND_RELATIONS",
            "frameUrl": repo_folders["09_CATALOG_AND_RELATIONS"]["frameUrl"],
            "purpose": "Master CSV databases (126 assets, 48 spots, 68 Premiere timelines) + SlateWorkstation import CSV.",
            "highlights": [
                {"token": "09_CATALOG_AND_RELATIONS/SUBWAY_SLATEWORKSTATION_IMPORT_TEMPLATE.csv", "label": "SlateWorkstation CSV"},
                {"token": "09_CATALOG_AND_RELATIONS/SUBWAY_SPOT_RELATIONS_MATRIX.csv", "label": "Spot Relations CSV"},
            ],
        },
    ]

    swatches = [
        {"name": "Subway Green®", "hex": "#008938", "rgb": "RGB 0, 137, 56", "note": "PMS 2426 C • Primary"},
        {"name": "Subway Yellow®", "hex": "#F2B700", "rgb": "RGB 242, 183, 0", "note": "CMYK 0, 28, 100, 0 • Primary"},
        {"name": "White", "hex": "#FFFFFF", "rgb": "RGB 255, 255, 255", "note": "Caption Fill / Knockout"},
        {"name": "Black", "hex": "#000000", "rgb": "RGB 0, 0, 0", "note": "4.0px Caption Stroke / Legal"},
        {"name": "Spinach Green", "hex": "#00491E", "rgb": "RGB 0, 73, 30", "note": "PMS 3537 C • Secondary"},
        {"name": "Monterey Yellow", "hex": "#FCE300", "rgb": "RGB 252, 227, 0", "note": "PMS 102 C • Secondary"},
    ]

    legal_templates = [
        {
            "label": "$6.99 Footlong (GM)",
            "text": "Redeemable at participating U.S. restaurants. Subway® app/online orders only. Sub Club members only. Add-ons addt'l. Plus tax. Addt'l fees apply on delivery. 1 use. Cannot combine with other offers. Excludes Deli Faves, 5 Meat Italian, & Big Hot Pastrami. Limited time. Freshly prepared per order. Subway® is a registered trademark of Subway US IP Holder LLC. ©2026 Subway US IP Holder LLC.",
        },
        {
            "label": "BOGO Footlong (GM)",
            "text": "Redeemable at participating U.S. restaurants. Subway® app/online orders only. Sub Club members only. Free Footlong sub of equal/lesser price. Add-ons addt'l. Plus tax. 1 use. Cannot combine with other offers. Excludes Fresh Fit®, Deli Faves, 5 Meat Italian, & Big Hot Pastrami. Limited time. Freshly prepared per order. Subway® is a registered trademark of Subway US IP Holder LLC. ©2026 Subway US IP Holder LLC.",
        },
        {
            "label": "Partner LTO — PepsiCo / Fritos (GM)",
            "text": "Freshly prepared per order. All beverage and snack brands are trademarks of PepsiCo, Inc. or its affiliates. ©2026. Subway® is a registered trademark owned by Subway US IP Holder LLC. ©2026 Subway US IP Holder LLC.",
        },
        {
            "label": "Partner LTO — PepsiCo / Fritos (HM Spanish)",
            "text": "Preparado al momento según su pedido. Todas las marcas de bebidas y botanas son marcas registradas de PepsiCo, Inc. o sus afiliadas. ©2026. Subway® es una marca registrada propiedad de Subway US IP Holder LLC. ©2026 Subway US IP Holder LLC.",
        },
    ]

    ratio_specs = {
        "16x9": {
            "size": "1920 × 1080",
            "role": "Broadcast Master / OLV / CTV",
            "endcard": "83.7% • Pos (960, 357)",
            "endcardBox": "857×261 px (44.6% W, Center Y 33.8%)",
            "captions": "Lower-Third: Y 848–912 px (Top 78.5%)",
            "captionsClearance": "22 px clean gap above legal super",
            "offer": "4for699: 72.9% • BOGO: 67.9%",
            "offerNote": "Center X 50%, Top/Upper-Mid",
            "legal": "Y 934–998 px (86.5%–92.4% Y)",
            "legalNote": "92.0% W • Black text on white lip",
        },
        "4x5": {
            "size": "1080 × 1350",
            "role": "Paid Social Feed",
            "endcard": "77.6% • Pos (540, 459)",
            "endcardBox": "793×238 px (73.4% W, Center Y 34.6%)",
            "captions": "Top-Safe: Y 134–197 px (Top 9.9%)",
            "captionsClearance": "74+ px above horizontal offer graphic",
            "offer": "4for699: 51.7% (90% W) • BOGO: 48.2%",
            "offerNote": "54 px L/R margins on 4for699",
            "legal": "Y 1107–1199 px (82.0%–88.8% Y)",
            "legalNote": "79.4% W • Gray counter skirt",
        },
        "9x16": {
            "size": "1080 × 1920",
            "role": "Reels / TikTok / Shorts",
            "endcard": "77.6% • Pos (540, 653)",
            "endcardBox": "793×237 px (73.4% W, Center Y 34.4%)",
            "captions": "Top-Safe: Y 193–256 px (Top 10.1%)",
            "captionsClearance": "Clears header UI + 66+ px above coin",
            "offer": "4for699 9x16 MOV: 100% • BOGO: 48.2%",
            "offerNote": "Dedicated vertical stack for 4for699",
            "legal": "Y 1585–1677 px (82.6%–87.3% Y)",
            "legalNote": "Clears bottom 243 px (12.7%) UI",
        },
        "1x1": {
            "size": "1080 × 1080",
            "role": "Paid Social Square",
            "endcard": "65.6% • Pos (540, 369)",
            "endcardBox": "672×202 px (62.2% W, Center Y 34.7%)",
            "captions": "Top-Safe: Y 106–169 px (Top 9.9%)",
            "captionsClearance": "67+ px above square offer super",
            "offer": "4for699: 51.7% (90% W) • BOGO: 40.7%",
            "offerNote": "54 px L/R margins on 4for699",
            "legal": "Y 926–1024 px (85.7%–94.8% Y)",
            "legalNote": "81.2% W • Gray counter skirt",
        },
    }

    ratio_boards = {
        "4up": [
            {"imgKey": "endcard_4up", "filename": "Endcard_Placement_All_Ratios_4Up.png", "title": "Endcard 4-Up", "caption": "83.7% (16x9), 77.6% (4x5 & 9x16), 65.6% (1x1) at Center Y ~34.4%"},
            {"imgKey": "offer_captions_4up", "filename": "Offer_Captions_Placement_All_Ratios_4Up.png", "title": "4for699 Offer & Captions 4-Up", "caption": "9x16 swaps to stacked BUILD_4for699_9x16.mov @ 100%; social captions at Top 10%"},
            {"imgKey": "bogo_4up", "filename": "BOGO_Offer_Placement_All_Ratios_4Up.png", "title": "BOGO Offer 4-Up", "caption": "BUILD_BOGO_16x9_02.mov scales 67.9% / 48.2% / 48.2% / 40.7%"},
        ],
        "16x9": [
            {"imgKey": "endcard_16x9", "filename": "Endcard_Guide_16x9.png", "title": "16x9 Endcard", "caption": "Scale 83.7% (857×261 px, Center Y 33.8%)"},
            {"imgKey": "offer_captions_16x9", "filename": "Offer_Captions_Guide_16x9.png", "title": "16x9 Captions & Offer", "caption": "Lower-Third Captions Y 848–912 px + 4for699 Offer @ 72.9%"},
        ],
        "4x5": [
            {"imgKey": "endcard_4x5", "filename": "Endcard_Guide_4x5.png", "title": "4x5 Endcard", "caption": "Scale 77.6% (793×238 px, Center 540, 466.5)"},
            {"imgKey": "offer_captions_4x5", "filename": "Offer_Captions_Guide_4x5.png", "title": "4x5 Captions & 4for699", "caption": "Top 9.9% Captions + Offer @ 51.7% (90% W)"},
            {"imgKey": "bogo_4x5", "filename": "BOGO_Offer_Guide_4x5.png", "title": "4x5 BOGO Offer", "caption": "BOGO @ 48.2% Scale (850×302 px)"},
        ],
        "9x16": [
            {"imgKey": "endcard_9x16", "filename": "Endcard_Guide_9x16.png", "title": "9x16 Endcard", "caption": "Scale 77.6% (793×237 px, Center 540, 660)"},
            {"imgKey": "offer_captions_9x16", "filename": "Offer_Captions_Guide_9x16.png", "title": "9x16 Captions & Stacked Offer", "caption": "Top 10.1% Captions + BUILD_4for699_9x16.mov @ 100%"},
            {"imgKey": "bogo_9x16", "filename": "BOGO_Offer_Guide_9x16.png", "title": "9x16 BOGO Offer", "caption": "BOGO @ 48.2% Scale (850×302 px)"},
        ],
        "1x1": [
            {"imgKey": "endcard_1x1", "filename": "Endcard_Guide_1x1.png", "title": "1x1 Endcard", "caption": "Scale 65.6% (672×202 px, Center 540, 375)"},
            {"imgKey": "offer_captions_1x1", "filename": "Offer_Captions_Guide_1x1.png", "title": "1x1 Captions & 4for699", "caption": "Top 9.9% Captions + Offer @ 51.7% (90% W)"},
            {"imgKey": "bogo_1x1", "filename": "BOGO_Offer_Guide_1x1.png", "title": "1x1 BOGO Offer", "caption": "BOGO @ 40.7% Scale (718×256 px)"},
        ],
    }

    checklist = [
        {"id": "qc1", "group": "Slating & Timing", "title": "Slating & Distribution Routing", "detail": "Confirm ONLY YSHZ* 16x9 broadcast linear masters carry an Ad-ID slate (528f / 22.022s @ 00:59:53:00 -> 01:00:00:00 FFOP, -24 LKFS, no NFA badge) for Extreme Reach, while client Deliverables Links receive unslated 360f SUBWTD* spots + 528f GENERIC_* NFA slates."},
        {"id": "qc2", "group": "Slating & Timing", "title": "Timecode & Export In/Out Range", "detail": "Confirm slated sequences start at 00:59:53:00 (2-pop @ 00:59:58:00) with First Frame of Picture at 01:00:00:00. Unslated SUBWTD* exports lock to 360 frames (15.015s @ 23.976 fps, 01:00:00:00 – 01:00:15:00); full slated 528f exports run 00:59:53:00 – 01:00:15:00."},
        {"id": "qc3", "group": "Slating & Timing", "title": "FrontCard Wipe Sync", "detail": "Confirm FrontCard_SW-Icon-Matte-01_021.mov lands on the exact first active picture frame across 16x9, 4x5, 9x16, and 1x1."},
        {"id": "qc4", "group": "Typography & Captions", "title": "Monotype Fonts & Caption Typography", "detail": "Verify Monotype font activation and Premiere Captions set to Proxima Nova Bold 64pt, White #FFFFFF, 4.0 px Outer Black Stroke #000000, centered horizontally (X=50%), with Caption track muted on Clean exports."},
        {"id": "qc5", "group": "Typography & Captions", "title": "Caption Safe Zones by Ratio", "detail": "Verify 16x9 captions sit at lower-third (Top 78.5% / Y 848–912 px) above legal, and all social ratios (4x5, 9x16, 1x1) sit at Top 10.0% clear of offer graphics."},
        {"id": "qc6", "group": "Scaling & Safe Zones", "title": "Cross-Ratio Consistency (Flame ↔ Premiere Parity)", "detail": "Whether social resizes (4x5, 9x16, 1x1) come out of Autodesk Flame or Premiere Pro, verify 1:1 visual consistency on Endcard (withoutR optical center: 44.6% W / 83.7% on 16x9; 73.4% W / 77.6% on 4x5 & 9x16; 62.2% W / 65.6% on 1x1 at ~34.4% Y) and offer super margins."},
        {"id": "qc7", "group": "Scaling & Safe Zones", "title": "9x16 Bottom UI Clearance", "detail": "Confirm bottom legal super on 9x16 stays within Y 82.6%–87.3% (1585–1677 px), leaving the bottom 243 px clear of Reels/TikTok/Shorts UI chrome."},
        {"id": "qc8", "group": "Audio & Market Parity", "title": "GM vs. HM Market Parity & Loudness", "detail": "Confirm -US-GM- (English) and -US-HM- (Spanish VO, captions, _SPAN offer graphics, Spanish legal) hit -24 LKFS for Broadcast Linear and -14 LKFS for Digital/Social."},
    ]

    core_payload = {
        "masterShareUrl": master_share_url,
        "logoDataUri": images["logo"],
        "portals": portals,
        "folderCards": folder_cards,
        "swatches": swatches,
        "legalTemplates": legal_templates,
        "ratioSpecs": ratio_specs,
        "ratioBoards": ratio_boards,
        "checklist": checklist,
        "docs": docs,
        "catData": cat_data,
        "relData": rel_data,
        "seqData": seq_data,
        "repoFolders": repo_folders,
        "repoByRel": repo_by_rel,
        "repoByName": repo_by_name,
        "repoByAdId": repo_by_adid,
    }

    guides_payload = {
        "images": {k: v for k, v in images.items() if k != "logo"}
    }

    return core_payload, guides_payload


def write_standalone_html(core_payload: dict, guides_payload: dict) -> None:
    index_html = (REPO_ROOT / "index.html").read_text(encoding="utf-8")
    styles_css = (REPO_ROOT / "assets" / "styles.css").read_text(encoding="utf-8")
    app_js = (REPO_ROOT / "assets" / "app.js").read_text(encoding="utf-8")

    # Inline CSS and standalone payload + app.js cleanly
    standalone_bundle = json.dumps(
        {"core": core_payload, "guides": guides_payload},
        ensure_ascii=False,
        separators=(",", ":"),
    ).replace("</script>", "<\\/script>")

    html = index_html.replace(
        '<link rel="stylesheet" href="assets/styles.css">',
        f"<style>\n{styles_css}\n</style>",
    ).replace(
        '<script src="assets/app.js"></script>',
        f"<script>\nwindow.__STANDALONE_BIBLE__ = {standalone_bundle};\n</script>\n<script>\n{app_js}\n</script>",
    )

    STANDALONE_HTML_OUT.write_text(html, encoding="utf-8")
    print(f"Wrote standalone HTML: {STANDALONE_HTML_OUT} ({STANDALONE_HTML_OUT.stat().st_size:,} bytes)")




def main() -> None:
    raw_pw = os.environ.get("SUBWAY_QC_PASSWORD", "")
    pw_norm = raw_pw.strip().lower()
    if not pw_norm:
        print("Error: SUBWAY_QC_PASSWORD environment variable is required.", file=sys.stderr)
        sys.exit(1)
    if not CACHE_FILE.exists():
        print(f"Error: Missing extraction cache {CACHE_FILE}", file=sys.stderr)
        sys.exit(1)

    core_payload, guides_payload = build_core_and_guides(pw_norm)

    CORE_VAULT_OUT.write_text(json.dumps(encrypt_payload(core_payload, pw_norm)), encoding="utf-8")
    GUIDES_VAULT_OUT.write_text(json.dumps(encrypt_payload(guides_payload, pw_norm)), encoding="utf-8")
    print(f"Wrote encrypted core vault: {CORE_VAULT_OUT} ({CORE_VAULT_OUT.stat().st_size:,} bytes)")
    print(f"Wrote encrypted guides vault: {GUIDES_VAULT_OUT} ({GUIDES_VAULT_OUT.stat().st_size:,} bytes)")

    write_standalone_html(core_payload, guides_payload)
    run_leak_audit(pw_norm, core_payload)


def run_leak_audit(password_norm: str, core_payload: dict) -> None:
    import re

    # Dynamically collect high-entropy secrets/URLs from decrypted payload so no secret literal lives in build_bible.py
    sensitive_tokens = set()
    for p in core_payload.get("portals", []):
        if p.get("password") and p["password"] != password_norm:
            sensitive_tokens.add(p["password"])
        if p.get("url"):
            sensitive_tokens.add(p["url"])
            for part in p["url"].split("/"):
                if len(part) >= 8 and part not in ("https:", "http:", "next.frame.io", "f.io", "share"):
                    sensitive_tokens.add(part)
    for r in core_payload.get("relData", []):
        if r.get("Ad_ID"):
            sensitive_tokens.add(r["Ad_ID"])

    tracked_candidates = [
        REPO_ROOT / "index.html",
        REPO_ROOT / "README.md",
        REPO_ROOT / "assets" / "styles.css",
        REPO_ROOT / "assets" / "app.js",
        CORE_VAULT_OUT,
        GUIDES_VAULT_OUT,
        Path(__file__).resolve(),
    ]
    leaks = []
    pw_assign_re = re.compile(r"""(?:password|pw)\s*[:=]+\s*['"]""" + re.escape(password_norm) + r"""['"]""", re.I)

    for path in tracked_candidates:
        txt = path.read_text(encoding="utf-8", errors="ignore")
        if pw_assign_re.search(txt):
            leaks.append((str(path), "hardcoded_password"))
        txt_low = txt.lower()
        for needle in sensitive_tokens:
            if needle.lower() in txt_low:
                leaks.append((str(path), needle))
    if leaks:
        print("LEAK AUDIT FAILED:", leaks, file=sys.stderr)
        sys.exit(1)
    print(f"Zero-plaintext leak audit PASSED ({len(sensitive_tokens)} sensitive tokens checked across {len(tracked_candidates)} tracked files).")


if __name__ == "__main__":
    main()
