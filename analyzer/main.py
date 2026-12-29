#!/usr/bin/env python3
"""
EduSecAnalyzer Main Entrypoint (Flask Web UI + CLI)
Usage:
  CLI Offline Preset Demo:
    python -m analyzer.main --preset owasp.org --output-html report.html --output-json report.json
  CLI Live Passive Scan:
    python -m analyzer.main --url https://example.com --output-html report.html
  Flask Web Server:
    python -m analyzer.main --serve --port 5000
"""
import argparse
import json
from pathlib import Path
from typing import Dict, Any

from .fetcher import PoliteFetcher
from .checks import run_all_checks
from .scoring import calculate_score
from .report import generate_html_report, generate_json_report
from .sample_targets import SAMPLE_SNAPSHOTS

def analyze_target(url_or_preset: str, active_lab_mode: bool = False, use_preset: bool = False) -> Dict[str, Any]:
    clean_key = url_or_preset.replace("https://", "").replace("http://", "").strip("/").lower()
    if clean_key.startswith("www.") and clean_key[4:] in SAMPLE_SNAPSHOTS:
        clean_key = clean_key[4:]

    if use_preset:
        snapshot = SAMPLE_SNAPSHOTS[clean_key]
    else:
        fetcher = PoliteFetcher()
        snapshot = fetcher.collect_target_snapshot(url_or_preset)

    findings = run_all_checks(snapshot, active_lab_mode=active_lab_mode)
    scoring = calculate_score(findings)
    return {"snapshot": snapshot, "scoring": scoring}

def create_flask_app():
    from flask import Flask, request, jsonify, render_template, Response
    app = Flask(__name__, template_folder="templates")

    @app.route("/")
    def index():
        return render_template("dashboard.html")

    @app.route("/api/scan", methods=["POST"])
    def api_scan():
        payload = request.get_json(silent=True) or {}
        target_url = (payload.get("url") or "https://www.owasp.org").strip()
        active_lab_mode = bool(payload.get("active_lab_mode", False))
        try:
            result = analyze_target(target_url, active_lab_mode=active_lab_mode)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(result)

    @app.route("/api/report/html", methods=["POST"])
    def api_report_html():
        payload = request.get_json(silent=True) or {}
        target_url = (payload.get("url") or "https://www.owasp.org").strip()
        active_lab_mode = bool(payload.get("active_lab_mode", False))
        result = analyze_target(target_url, active_lab_mode=active_lab_mode)
        html_doc = generate_html_report(result["snapshot"], result["scoring"])
        return Response(html_doc, mimetype="text/html")

    return app

def main():
    parser = argparse.ArgumentParser(description="EduSecAnalyzer - Passive Website Security Analyzer (Flask + CLI)")
    parser.add_argument("--url", help="Target website URL to analyze passively")
    parser.add_argument("--preset", choices=list(SAMPLE_SNAPSHOTS.keys()), help="Run against a built-in benchmark target profile")
    parser.add_argument("--active-lab-mode", action="store_true", help="Enable allowlisted local lab header check (localhost/DVWA/Juice Shop only)")
    parser.add_argument("--output-html", help="Path to write HTML report")
    parser.add_argument("--output-json", help="Path to write JSON report")
    parser.add_argument("--serve", action="store_true", help="Start the Flask Web Dashboard UI")
    parser.add_argument("--port", type=int, default=5000, help="Port for Flask Web UI (default: 5000)")
    args = parser.parse_args()

    if args.serve:
        app = create_flask_app()
        app.run(host="127.0.0.1", port=args.port, debug=False)
        return

    target = args.preset or args.url or "owasp.org"
    res = analyze_target(target, active_lab_mode=args.active_lab_mode, use_preset=bool(args.preset))
    sc = res["scoring"]
    print(f"=== EduSecAnalyzer Passive Security Summary: {res['snapshot']['target_url']} ===")
    print(f"Overall Score: {sc['final_score']}/100 (Grade {sc['grade']})")
    print(f"Findings: {sc['severity_counts']}")

    if args.output_html:
        Path(args.output_html).write_text(generate_html_report(res["snapshot"], sc), encoding="utf-8")
        print(f"Saved HTML report to {args.output_html}")
    if args.output_json:
        Path(args.output_json).write_text(generate_json_report(res["snapshot"], sc), encoding="utf-8")
        print(f"Saved JSON report to {args.output_json}")

if __name__ == "__main__":
    main()
