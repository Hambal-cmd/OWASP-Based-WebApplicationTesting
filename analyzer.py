
import json

def analyze_scan():

    with open("scan.json", "r") as file:
        data = json.load(file)

    high = 0
    medium = 0
    low = 0

    for alert in data["alerts"]:

        severity = alert["severity"]

        if severity == "High":
            high += 1

        elif severity == "Medium":
            medium += 1

        elif severity == "Low":
            low += 1

    return {
        "high": high,
        "medium": medium,
        "low": low
    }
