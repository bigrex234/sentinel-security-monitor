
# SENTINEL 🔐

### Security Monitoring & Threat Detection System

SENTINEL is a Python-based cybersecurity learning project
that monitors login activity, detects suspicious authentication
patterns, and displays security alerts through a dashboard.

## Features

- User authentication
- Password hashing
- Login activity logging
- IP address tracking
- Brute-force activity detection
- Threat severity classification
- Security statistics dashboard
- Recent login activity monitoring

## Technologies

- Python
- Flask
- SQLite
- HTML
- CSS
- JavaScript
- Git and GitHub

## Detection Rules

SENTINEL currently uses these educational detection thresholds:

| Failed attempts | Severity |
|---|---|
| 5–9 | Medium |
| 10–19 | High |
| 20+ | Critical |

Attempts are evaluated within a five-minute window.

## Project Structure

sentinel/
- app.py
- database.py
- requirements.txt
- templates/
- static/
- instance/

## Running Locally

1. Clone the repository.
2. Create a Python virtual environment.
3. Install requirements.
4. Configure development credentials and secrets.
5. Initialize the database.
6. Start the Flask application.

## Project Status

Under active development.

## Disclaimer

This is an educational cybersecurity project.
It is not intended to replace production security systems.
