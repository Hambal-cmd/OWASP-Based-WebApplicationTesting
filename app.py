
import json
from urllib.parse import urlsplit

from flask import Flask, render_template, request, redirect, url_for
from database import get_db

app = Flask(__name__)


# DASHBOARD
@app.route("/")
def home():

    connection = get_db()

    findings = connection.execute(
        "SELECT severity FROM findings"
    ).fetchall()

    connection.close()

    results = {
        "high": sum(1 for f in findings if f["severity"] == "High"),
        "medium": sum(1 for f in findings if f["severity"] == "Medium"),
        "low": sum(1 for f in findings if f["severity"] == "Low")
    }

    return render_template("index.html", results=results)


# SCAN REPORTS
@app.route("/reports")
def reports():

    connection = get_db()

    alerts = connection.execute("""
        SELECT name, severity, description
        FROM findings
        ORDER BY id DESC
    """).fetchall()

    connection.close()

    return render_template("reports.html", alerts=alerts)


# COVERAGE MAPPING
@app.route("/coverage")
def coverage():

    mappings = [
        {
            "name": "SQL Injection",
            "reference": "WSTG-INPV-05",
            "category": "Input Validation",
            "status": "Mapping candidate"
        },
        {
            "name": "Cross-Site Scripting",
            "reference": "WSTG-INPV-01",
            "category": "Input Validation",
            "status": "Mapping candidate"
        }
    ]

    return render_template(
        "coverage.html",
        mappings=mappings
    )


# ACCESS CONTROL
@app.route("/access-control")
def access_control():

    comparisons = [
        {
            "role": "User A",
            "resource": "Profile Resource",
            "result": "Access Granted",
            "assessment": "Expected"
        },
        {
            "role": "User B",
            "resource": "Profile Resource",
            "result": "Access Denied",
            "assessment": "Expected"
        },
        {
            "role": "Unauthenticated",
            "resource": "Profile Resource",
            "result": "Access Denied",
            "assessment": "Expected"
        }
    ]

    return render_template(
        "access_control.html",
        comparisons=comparisons
    )


# AUTOMATION AND HISTORY

# AUTOMATION AND HISTORY

# AUTOMATION AND HISTORY
@app.route("/automation")
def automation():

    connection = get_db()

    history = connection.execute("""
        SELECT
            scans.id,
            targets.name AS target,
            scans.status,
            COUNT(findings.id) AS findings
        FROM scans
        LEFT JOIN targets ON scans.target_id = targets.id
        LEFT JOIN findings ON scans.id = findings.scan_id
        GROUP BY scans.id
        ORDER BY scans.id DESC
    """).fetchall()

    connection.close()

    # Placeholder comparison data for the prototype
    comparison = {
        "new": 0,
        "fixed": 0,
        "unchanged": 0
    }

    return render_template(
        "automation.html",
        history=history,
        comparison=comparison
    )

# SECURITY LAB
@app.route("/lab")
def lab():

    connection = get_db()

    targets = connection.execute(
        "SELECT * FROM targets ORDER BY id DESC"
    ).fetchall()

    connection.close()

    return render_template("lab.html", targets=targets)


# REGISTER TARGET
@app.route("/register-target", methods=["POST"])
def register_target():

    name = request.form.get("name", "").strip()
    url = request.form.get("url", "").strip()
    permission = request.form.get("permission")

    if not name or not url or not permission:
        return "Please provide all details and confirm permission.", 400

    parsed_url = urlsplit(url)

    # Only local lab applications are allowed for now.
    if (
        parsed_url.scheme not in ("http", "https")
        or parsed_url.hostname not in ("localhost", "127.0.0.1")
        or parsed_url.username
        or parsed_url.password
    ):
        return "Please register a valid local lab application URL.", 400

    connection = get_db()

    connection.execute(
        "INSERT INTO targets (name, url) VALUES (?, ?)",
        (name, url)
    )

    connection.commit()
    connection.close()

    return redirect(url_for("lab"))

# CREATE SAMPLE SCAN
@app.route("/create-scan/<int:target_id>", methods=["POST"])
def create_scan(target_id):

    connection = get_db()

    target = connection.execute(
        "SELECT * FROM targets WHERE id = ?",
        (target_id,)
    ).fetchone()

    if target is None:
        connection.close()
        return "Target not found.", 404

    connection.execute(
        """
        INSERT INTO scans (target_id, status, source, is_sample)
        VALUES (?, ?, ?, ?)
        """,
        (target_id, "Completed", "Sample Scan", 1)
    )

    connection.commit()
    connection.close()

    return redirect(url_for("lab"))


# ABOUT PROJECT
@app.route("/about")
def about():

    return render_template("about.html")


if __name__ == "__main__":
    app.run(debug=True)
