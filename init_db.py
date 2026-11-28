import json
from database import get_db, init_db
from pathlib import Path

SAMPLE = Path(__file__).parent / "data" /"sample_scan.json"

# Create database tables
init_db()

connection = get_db()
cursor = connection.cursor()

# Import existing sample data only if no scan exists
cursor.execute("SELECT COUNT(*) FROM scans")
scan_count = cursor.fetchone()[0]

if scan_count == 0:

    with open(SAMPLE, "r") as file:
        data = json.load(file)

    cursor.execute("""
        INSERT INTO scans (status, source, is_sample)
        VALUES (?, ?, ?)
    """, ("Completed", "Sample JSON", 1))

    scan_id = cursor.lastrowid

    for alert in data["alerts"]:

        cursor.execute("""
            INSERT INTO findings (scan_id, name, severity)
            VALUES (?, ?, ?)
        """, (
            scan_id,
            alert["name"],
            alert["severity"]
        ))

    connection.commit()

connection.close()

print("Database initialised successfully!")
