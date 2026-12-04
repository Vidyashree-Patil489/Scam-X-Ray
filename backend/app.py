

import io
import os
import re
import logging
from flask import Flask, request, jsonify
from flask_cors import CORS
from dotenv import load_dotenv
from PIL import Image, UnidentifiedImageError
from werkzeug.exceptions import RequestEntityTooLarge

load_dotenv()

from services.rule_engine import get_rule_analysis
from services.predictor import get_ml_score
from services.url_analyzer import analyze_url_comprehensive, get_explicit_scheme
from services.analyzer import get_claude_explanation, get_url_ai_explanation
from services.category_classifier import classify_threat

app = Flask(__name__)
CORS(app)

# Limit request bodies to 5 MB (enforced on image uploads)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024


@app.errorhandler(RequestEntityTooLarge)
@app.errorhandler(413)
def handle_large_payload(error):
    return jsonify({
        "success": False,
        "error": "Image file exceeds maximum allowed size of 5 MB"
    }), 413


def score_to_risk_level(score: int) -> str:
    if score <= 30:
        return "Low"
    elif score <= 70:
        return "Medium"
    return "High"


# Weighted score aggregation constants for text/OCR scans
WEIGHT_RULES = 0.40
WEIGHT_AI = 0.35
WEIGHT_ML = 0.25

# Evidence floor: high-confidence deterministic rule matches cannot drop below High risk
EVIDENCE_FLOOR_RULE_THRESHOLD = 75
EVIDENCE_FLOOR_SCORE = 75

# Agreement floor: when both AI and ML layers are available and strongly agree on high risk,
# the composite score is floored at High risk (71)
AGREEMENT_FLOOR_AI_THRESHOLD = 80
AGREEMENT_FLOOR_ML_THRESHOLD = 60
AGREEMENT_FLOOR_SCORE = 71


def compute_text_composite_score(
    rule_score: int | None,
    ml_score: float | int | None,
    llm_score: int | None,
) -> int:
    """
    Weighted combination with evidence floor and AI/ML agreement floor for text/OCR scans.
    Weights: Rules 0.40, AI 0.35, ML 0.25.
    If a layer is unavailable/None, weights are renormalised across available layers.
    Evidence floor: if rule_score >= 75, composite score is at least 75 and at least rule_score.
    Agreement floor: if both AI (>= 80) and ML (>= 60) are available, composite score is at least 71.
    """
    weights = {}
    scores = {}

    if rule_score is not None:
        weights["rules"] = WEIGHT_RULES
        scores["rules"] = float(rule_score)

    if llm_score is not None:
        weights["ai"] = WEIGHT_AI
        scores["ai"] = float(llm_score)

    if ml_score is not None:
        weights["ml"] = WEIGHT_ML
        scores["ml"] = float(ml_score)

    if not scores:
        return 0

    total_weight = sum(weights.values())
    raw_composite = sum(scores[k] * (weights[k] / total_weight) for k in scores)

    # Evidence floor: if rule_score >= 75, overall must not drop below rule_score or 75
    if rule_score is not None and rule_score >= EVIDENCE_FLOOR_RULE_THRESHOLD:
        raw_composite = max(raw_composite, float(rule_score), float(EVIDENCE_FLOOR_SCORE))

    # Agreement floor: if AI >= 80 AND ML >= 60 (both available), overall is at least 71
    if (
        llm_score is not None
        and ml_score is not None
        and llm_score >= AGREEMENT_FLOOR_AI_THRESHOLD
        and ml_score >= AGREEMENT_FLOOR_ML_THRESHOLD
    ):
        raw_composite = max(raw_composite, float(AGREEMENT_FLOOR_SCORE))

    return int(round(raw_composite))


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/analyze", methods=["POST"])
def analyze():
    body = request.get_json(silent=True)

    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400

    text = body.get("text", "")
    url = body.get("url", "")

    if not isinstance(text, str) or not isinstance(url, str):
        return jsonify({"error": "'text' and 'url' must be strings."}), 400

    text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    url = url.strip()

    if not text and not url:
        return jsonify({"error": "Provide message text, a URL, or both."}), 400

    if url:
        explicit_scheme = get_explicit_scheme(url)
        if explicit_scheme is not None and explicit_scheme not in ("http", "https"):
            return jsonify({"error": "Only http and https links are supported"}), 400

        base_part = url.split("?", 1)[0].split("#", 1)[0]
        has_multiple = (
            len(re.findall(r"https?://", base_part, re.IGNORECASE)) > 1
            or ("," in base_part and len([p for p in base_part.split(",") if "." in p.strip()]) > 1)
            or (";" in base_part and len([p for p in base_part.split(";") if "." in p.strip()]) > 1)
        )
        if re.search(r"\s", url) or has_multiple:
            return jsonify({"error": "Enter one URL at a time"}), 400

    # =========================================================================
    # PATH A: URL-ONLY SCAN (Independent 3-layer architecture)
    # =========================================================================
    if url and not text:
        url_result = analyze_url_comprehensive(url, execute_network=True)
        if url_result.get("error"):
            return jsonify({"error": url_result["error"]}), 400
        threat_score = url_result["threat_score"]
        indicators = url_result["indicators"]
        verification_checks = url_result["verification_checks"]
        url_verdict = url_result["verdict"]
        url_verdict_reason = url_result["verdict_reason"]

        ai_result = get_url_ai_explanation(
            url=url,
            verdict=url_verdict,
            threat_score=threat_score,
            indicators=indicators,
            verification_checks=verification_checks,
            is_reserved=url_result.get("is_reserved_example", False),
        )

        explanation = ai_result["explanation"]
        safety_tips = ai_result["safety_tips"]
        llm_score = None  # Explicitly N/A for URL-only scans

        # Overall risk derived from threat indicators and verdict only
        if url_verdict == "Malicious":
            risk_score = 100
            risk_level = "High"
            scam_category = "Known Phishing Link"
        elif url_verdict in ("Suspicious", "Suspicious / Potentially Fraudulent"):
            risk_score = threat_score
            risk_level = "High" if risk_score > 70 else "Medium"
            scam_category = "Potentially Fraudulent Link"
        elif url_verdict in ("No threat found", "Likely Legitimate"):
            risk_score = 0
            risk_level = "Low"
            scam_category = "No Threat Detected"
        else:  # Unknown / Unverified
            risk_score = threat_score
            risk_level = "Unknown"
            if url_result.get("is_reserved_example"):
                scam_category = "Unknown (Reserved Example Domain)"
            elif any(i.get("id") == "user_content_platform" for i in indicators):
                scam_category = "Unknown (User-Content Platform)"
            else:
                scam_category = "Unknown URL"

        if indicators:
            classification_criteria = [
                f"{i['id']}: {i['description']} ('{i['value']}')"
                for i in indicators
            ]
        else:
            classification_criteria = [
                "No structural threat indicators detected in the URL syntax."
            ]

        response = {
            "text": "",
            "jobText": "",
            "rule_flags": [],
            "text_flags": [],
            "url_flags": url_result["url_flags"],
            "rule_score": None,
            "ml_score": None,
            "url_score": threat_score,
            "llm_score": None,
            "url": url_result.get("url", url),
            "categories": [],
            "risk_score": risk_score,
            "risk_level": risk_level,
            "explanation": explanation,
            "safety_tips": safety_tips,
            "scam_category": scam_category,
            "classification_criteria": classification_criteria,
            "radar_indicators": {
                "urgency": 0,
                "payment": 0,
                "url_risk": threat_score,
                "ml_score": 0,
                "impersonation": 75 if any(i["id"] in ("subdomain_brand_spoof", "brand_lookalike_domain") for i in indicators) else 0,
            },
            "verdict": url_verdict,
            "url_verdict": url_verdict,
            "url_verdict_reason": url_verdict_reason,
            "confidence": url_result.get("confidence", "medium"),
            "indicators": indicators,
            "url_indicators": indicators,
            "verification": url_result.get("verification", verification_checks),
            "verification_checks": verification_checks,
            "evidence": url_result.get("evidence", []),
            "limitations": url_result.get("limitations", []),
            "recommended_actions": url_result.get("recommended_actions", []),
            "matches": [],
        }

        return jsonify(response), 200

    # =========================================================================
    # PATH B: TEXT / OCR SCAN (Preserved recruitment fraud pipeline)
    # =========================================================================
    # Layer 1: rules
    rule_result = get_rule_analysis(text)
    rule_score = int(rule_result.get("rule_score", 0))
    text_flags = rule_result.get("rule_flags", [])
    categories = rule_result.get("categories", [])
    matches = rule_result.get("matches", [])
    highlight_spans = rule_result.get("highlight_spans", [])

    # Layer 2: ML
    ml_score = None
    if text:
        try:
            ml_score = get_ml_score(text)
        except Exception:
            app.logger.exception("ML predictor failed")

    # Layer 3: URL (if accompanying URL provided)
    if url:
        try:
            url_result = analyze_url_comprehensive(url, execute_network=True)
        except Exception:
            app.logger.exception("URL analyzer failed")
            url_result = {
                "url": url,
                "hostname": "",
                "registered_domain": "",
                "is_reserved_example": False,
                "threat_score": 40,
                "url_score": 40,
                "indicators": [],
                "url_flags": ["URL analysis could not be completed. Verify this link independently."],
                "verification_checks": [],
                "verdict": "Unverified",
                "verdict_reason": "URL inspection failed to complete.",
            }
    else:
        url_result = {
            "url": "",
            "hostname": "",
            "registered_domain": "",
            "is_reserved_example": False,
            "threat_score": None,
            "url_score": None,
            "indicators": [],
            "url_flags": [],
            "verification_checks": [],
            "verdict": None,
            "verdict_reason": None,
        }

    url_score = url_result.get("url_score")
    url_flags = url_result.get("url_flags", [])
    all_flags = list(text_flags) + list(url_flags)

    # Detect OCR scan
    raw_input_type = str(body.get("input_type", "")).lower()
    is_ocr = "ocr" in raw_input_type or "image" in raw_input_type

    # Defaults if AI is unavailable
    explanation = (
        "Automated analysis completed. Review the detected indicators "
        "and verify the source before taking action."
    )
    safety_tips = [
        "Never pay any fee to get a job. Real employers don't charge you.",
        "Verify the company on its official website and LinkedIn.",
        "Be careful if they only talk to you on WhatsApp or Telegram.",
    ]
    llm_score = None

    try:
        ai_result = get_claude_explanation(
            job_text=text,
            rule_flags=all_flags,
            ml_score=ml_score if ml_score is not None else rule_score,
            is_ocr=is_ocr,
        )
        explanation = ai_result.get("explanation") or explanation
        safety_tips = ai_result.get("safety_tips") or safety_tips
        llm_score = ai_result.get("llm_score")
    except Exception:
        app.logger.exception("AI explanation failed")

    # Overall risk aggregation for text/OCR scans: weighted combination with evidence floor
    risk_score = compute_text_composite_score(rule_score, ml_score, llm_score)

    # If an accompanying URL was also provided and evaluated, factor its threat score
    if url and url_score is not None:
        risk_score = max(risk_score, url_score)

    risk_level = score_to_risk_level(risk_score)

    threat_info = classify_threat(
        text=text,
        url=url,
        matches=matches,
        categories=categories,
        url_result=url_result,
        ml_score=ml_score,
        risk_score=risk_score,
    )

    response = {
        "text": text,
        "jobText": text,
        "rule_flags": text_flags,
        "text_flags": text_flags,
        "url_flags": url_flags,
        "rule_score": rule_score,
        "ml_score": ml_score,
        "url_score": url_score,
        "llm_score": llm_score,
        "url": url_result.get("url", url),
        "categories": categories,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "explanation": explanation,
        "safety_tips": safety_tips,
        "scam_category": threat_info["scam_category"],
        "classification_criteria": threat_info["classification_criteria"],
        "radar_indicators": threat_info["radar_indicators"],
        "url_verdict": url_result.get("verdict") if url else None,
        "url_verdict_reason": url_result.get("verdict_reason") if url else None,
        "indicators": url_result.get("indicators", []) if url else None,
        "verification_checks": url_result.get("verification_checks", []) if url else None,
        "matches": matches,
        "flags": matches,
        "highlight_spans": highlight_spans,
    }

    return jsonify(response), 200



    
MAX_IMAGE_SIZE = 5 * 1024 * 1024  # 5 MB
MAX_PIXEL_COUNT = 25_000_000  # 25 megapixels (e.g. 5000 x 5000)
ALLOWED_IMAGE_FORMATS = {"JPEG", "PNG", "WEBP"}


@app.route("/analyze-image", methods=["POST"])
def analyze_image():
    if "image" not in request.files:
        return jsonify({
            "success": False,
            "error": "No image uploaded"
        }), 400

    image_file = request.files["image"]

    if not image_file or not image_file.filename or image_file.filename.strip() == "":
        return jsonify({
            "success": False,
            "error": "Please select an image"
        }), 400

    file_bytes = image_file.read()

    if len(file_bytes) == 0:
        return jsonify({
            "success": False,
            "error": "Image file is empty"
        }), 400

    if len(file_bytes) > MAX_IMAGE_SIZE:
        return jsonify({
            "success": False,
            "error": "Image file exceeds maximum allowed size of 5 MB"
        }), 413

    # Verify genuine image format and data in memory via Pillow
    try:
        img = Image.open(io.BytesIO(file_bytes))
        image_format = (img.format or "").upper()

        if image_format not in ALLOWED_IMAGE_FORMATS:
            return jsonify({
                "success": False,
                "error": f"Unsupported image format '{image_format}'. Only JPEG, PNG, and WebP are allowed"
            }), 415

        width, height = img.size
        if width * height > MAX_PIXEL_COUNT:
            return jsonify({
                "success": False,
                "error": "Image pixel count exceeds safe limits"
            }), 400

        img.load()
    except Image.DecompressionBombError:
        return jsonify({
            "success": False,
            "error": "Image pixel count exceeds safe limits"
        }), 400
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError):
        return jsonify({
            "success": False,
            "error": "Invalid or corrupted image file"
        }), 400

    # Lazy-load image detector to isolate dependencies and prevent startup failures
    try:
        from services.smaug_detector import detect_image
    except ImportError:
        app.logger.exception("Failed to import image_detector module")
        return jsonify({
            "success": False,
            "error": "Image detection is temporarily unavailable"
        }), 503

    try:
        result = detect_image(img)
        return jsonify(result), 200
    except Exception:
        app.logger.exception("Image detection inference failed")
        return jsonify({
            "success": False,
            "error": "Image detection failed"
        }), 500


if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", 5000))
    debug = os.getenv("FLASK_DEBUG", "").strip().lower() in ("1", "true", "yes", "on")
    app.run(host=host, port=port, debug=debug)