import ipaddress
import sqlite3
import os

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)

from werkzeug.security import check_password_hash
from database import init_db, DATABASE

app = Flask(__name__)

# Development secret. Change this before deployment.
app.secret_key = os.environ.get(
    "SECRET_KEY",
    "local-development-key-change-before-deployment"
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False  # Local HTTP development only
)


def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def record_login(username, success):
    connection = get_db()

    ip_address = request.remote_addr

    connection.execute("""
        INSERT INTO login_events
        (username, ip_address, success)
        VALUES (?, ?, ?)
    """, (username, ip_address, success))

    connection.commit()
    connection.close()


# Initialize the database
init_db()


@app.route("/", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        connection = get_db()

        user = connection.execute("""
            SELECT * FROM users
            WHERE username = ?
        """, (username,)).fetchone()

        connection.close()

        if user and check_password_hash(
            user["password_hash"], password
        ):

            record_login(username, 1)

            session.clear()
            session["username"] = username

            return redirect(url_for("dashboard"))

        record_login(username or "unknown", 0)

        flash("Invalid username or password.")

    return render_template("login.html")




@app.route("/dashboard")
def dashboard():

    if "username" not in session:
        return redirect(url_for("login"))

    connection = get_db()

    # Get the latest 20 login events
    events = connection.execute("""
        SELECT *
        FROM login_events
        ORDER BY id DESC
        LIMIT 20
    """).fetchall()

    # Calculate login statistics
    stats = connection.execute("""
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(success), 0) AS successful,
            COALESCE(SUM(CASE
                WHEN success = 0 THEN 1
                ELSE 0
            END), 0) AS failed
        FROM login_events
    """).fetchone()

    # Detect suspicious IP addresses
    alerts = connection.execute("""
        SELECT
            ip_address,
            COUNT(*) AS failed_attempts
        FROM login_events
        WHERE success = 0
        AND created_at >= datetime('now', '-5 minutes')
        AND ip_address IS NOT NULL
        GROUP BY ip_address
        HAVING COUNT(*) >= 5
    """).fetchall()

    connection.close()

    # Assign severity levels
    threat_alerts = []

    for alert in alerts:

        attempts = alert["failed_attempts"]

        if attempts >= 20:
            severity = "CRITICAL"

        elif attempts >= 10:
            severity = "HIGH"

        else:
            severity = "MEDIUM"

        threat_alerts.append({
            "ip_address": alert["ip_address"],
            "failed_attempts": attempts,
            "severity": severity
        })

    return render_template(
        "dashboard.html",
        username=session["username"],
        events=events,
        alerts=threat_alerts,
        stats=stats
    )


@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    return redirect(url_for("login"))



@app.route("/investigate", methods=["GET"])
def investigate():

    if "username" not in session:
        return redirect(url_for("login"))

    searched_ip = request.args.get("ip", "").strip()

    results = None
    events = []
    error = None

    if searched_ip:

        # Validate the IP address
        try:
            ipaddress.ip_address(searched_ip)
        except ValueError:
            error = "Please enter a valid IP address."

        if not error:

            connection = get_db()

            # Calculate activity for this IP
            results = connection.execute("""
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(success), 0) AS successful,
                    COALESCE(SUM(
                        CASE WHEN success = 0 THEN 1 ELSE 0 END
                    ), 0) AS failed
                FROM login_events
                WHERE ip_address = ?
            """, (searched_ip,)).fetchone()

            # Retrieve its login history
            events = connection.execute("""
                SELECT *
                FROM login_events
                WHERE ip_address = ?
                ORDER BY id DESC
                LIMIT 50
            """, (searched_ip,)).fetchall()

            connection.close()

    return render_template(
        "investigate.html",
        searched_ip=searched_ip,
        results=results,
        events=events,
        error=error
    )

if __name__ == "__main__":
    app.run(debug=True)
