
from datetime import datetime


WINDOW_MINUTES = 5


def detect_threats(connection):

    threats = []

    # DETECTION A: Brute-force attempts
    brute_force = connection.execute("""
        SELECT
            ip_address,
            COUNT(*) AS attempts
        FROM login_events
        WHERE success = 0
        AND created_at >= datetime('now', '-5 minutes')
        AND ip_address IS NOT NULL
        GROUP BY ip_address
        HAVING COUNT(*) >= 5
    """).fetchall()

    for event in brute_force:

        attempts = event["attempts"]

        if attempts >= 20:
            severity = "CRITICAL"
        elif attempts >= 10:
            severity = "HIGH"
        else:
            severity = "MEDIUM"

        threats.append({
            "type": "Brute-force activity",
            "source": event["ip_address"],
            "details": f"{attempts} failed login attempts",
            "severity": severity
        })

    # DETECTION B: Username enumeration
    enumeration = connection.execute("""
        SELECT
            ip_address,
            COUNT(DISTINCT username) AS usernames
        FROM login_events
        WHERE success = 0
        AND created_at >= datetime('now', '-5 minutes')
        AND ip_address IS NOT NULL
        GROUP BY ip_address
        HAVING COUNT(DISTINCT username) >= 5
    """).fetchall()

    for event in enumeration:

        threats.append({
            "type": "Possible username enumeration",
            "source": event["ip_address"],
            "details": (
                f"{event['usernames']} different usernames "
                "attempted unsuccessfully"
            ),
            "severity": "MEDIUM"
        })

    # DETECTION C: Distributed password spraying
    spraying = connection.execute("""
        SELECT
            username,
            COUNT(DISTINCT ip_address) AS source_count
        FROM login_events
        WHERE success = 0
        AND created_at >= datetime('now', '-5 minutes')
        AND ip_address IS NOT NULL
        GROUP BY username
        HAVING COUNT(DISTINCT ip_address) >= 3
    """).fetchall()

    for event in spraying:

        threats.append({
            "type": "Possible distributed password spraying",
            "source": event["username"],
            "details": (
                f"Failed login attempts from "
                f"{event['source_count']} different IP addresses"
            ),
            "severity": "HIGH"
        })

    return threats
