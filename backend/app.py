"""ScamShield Flask application.

Serves templates/index.html on "/" and exposes the JSON API:
    POST   /api/analyze   {"text": "...", "mode": "general" | "job" | "url"}
    GET    /api/history
    DELETE /api/history

CORS headers are added for the Vite dev server (any origin by default; set CORS_ORIGIN to restrict).
"""

import logging
import os

from flask import Flask, jsonify, render_template, request
from jinja2 import TemplateNotFound

import database
import ml_engine

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("scamshield")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MAX_TEXT_LENGTH = 10000

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # 1 MB request limit
app.json.sort_keys = False

# Initialise storage and train the model once at startup.
database.init_db()
MODEL_INFO = ml_engine.warm_up()
logger.info("ScamShield ready: %s", MODEL_INFO)


@app.after_request
def add_cors(response):
    response.headers["Access-Control-Allow-Origin"] = os.environ.get("CORS_ORIGIN", "*")
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response


@app.route("/api/<path:_p>", methods=["OPTIONS"])
def cors_preflight(_p):
    return ("", 204)


def to_record(scan):
    """Shape a stored scan the way the frontend reads it."""
    result = scan.get("result") or {}
    scan_type = {"general": "message", "job": "job", "url": "url"}.get(scan["mode"], "message")
    raw = dict(result)
    raw.update({
        "id": str(scan["id"]), "scannedAt": scan["created_at"], "content": scan["input_text"],
        "riskLevel": scan["risk_level"], "riskScore": scan["risk_score"],
        "findings": result.get("findings", []), "recommendations": result.get("recommendations", []),
    })
    return {
        **scan,
        "id": str(scan["id"]), "scanType": scan_type, "content": scan["input_text"],
        "scannedAt": scan["created_at"], "riskScore": scan["risk_score"],
        "riskLevel": scan["risk_level"], "rawResult": raw,
    }


# --------------------------------------------------------------------------- pages
@app.route("/")
def index():
    try:
        return render_template("index.html")
    except TemplateNotFound:
        return (
            "<!doctype html><html><head><meta charset='utf-8'><title>ScamShield API</title></head>"
            "<body style='font-family:sans-serif;max-width:640px;margin:48px auto'>"
            "<h1>ScamShield backend is running</h1>"
            "<p><code>templates/index.html</code> was not found. Add it to serve the frontend.</p>"
            "<ul><li>POST /api/analyze</li><li>GET /api/history</li><li>DELETE /api/history</li></ul>"
            "</body></html>",
            200,
        )


# --------------------------------------------------------------------------- API
@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be JSON, e.g. {\"text\": \"...\", \"mode\": \"general\"}."}), 400

    text = payload.get("text")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Field 'text' is required and must be a non-empty string."}), 400
    text = text.strip()
    if len(text) > MAX_TEXT_LENGTH:
        return jsonify({"error": f"Text is too long (max {MAX_TEXT_LENGTH} characters)."}), 400

    mode = payload.get("mode", "general")
    if not isinstance(mode, str) or mode.strip().lower() not in ml_engine.MODES:
        return jsonify({"error": "Field 'mode' must be one of: general, job, url."}), 400
    mode = mode.strip().lower()

    try:
        result = ml_engine.analyze(text, mode)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    saved = database.save_scan(
        input_text=text,
        mode=mode,
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        category=result["category"],
        result=result,
    )
    result["id"] = str(saved["id"])
    result["created_at"] = saved["created_at"]
    result["scanned_at"] = saved["created_at"]
    result["scannedAt"] = saved["created_at"]
    result["content"] = text
    result["riskScore"] = result["risk_score"]
    result["riskLevel"] = result["risk_level"]
    return jsonify(result), 200


@app.route("/api/scan/<int:scan_id>", methods=["GET"])
def api_get_scan(scan_id):
    scan = database.get_scan(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found."}), 404
    return jsonify(to_record(scan)), 200


@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify({"status": "ok", "model": MODEL_INFO}), 200


@app.route("/api/history", methods=["GET"])
def api_history():
    try:
        limit = int(request.args.get("limit", 200))
    except ValueError:
        return jsonify({"error": "Query parameter 'limit' must be an integer."}), 400
    scans = database.get_all_scans(limit=limit)
    return jsonify({"history": [to_record(x) for x in scans], "count": len(scans), "stats": database.get_stats()}), 200


@app.route("/api/history", methods=["DELETE"])
def api_clear_history():
    deleted = database.clear_scans()
    return jsonify({"deleted": deleted, "stats": database.get_stats()}), 200


# --------------------------------------------------------------------------- errors
def _json_error(message, status):
    return jsonify({"error": message}), status


@app.errorhandler(404)
def handle_404(_error):
    if request.path.startswith("/api/"):
        return _json_error("Endpoint not found.", 404)
    return "Not found", 404


@app.errorhandler(405)
def handle_405(_error):
    return _json_error("Method not allowed for this endpoint.", 405)


@app.errorhandler(413)
def handle_413(_error):
    return _json_error("Request body is too large.", 413)


@app.errorhandler(500)
def handle_500(error):
    logger.exception("Unhandled server error: %s", error)
    return _json_error("Internal server error.", 500)


if __name__ == "__main__":
    app.run(
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", "5000")),
        debug=False,
    )
