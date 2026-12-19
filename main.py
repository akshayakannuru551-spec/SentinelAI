import re
import csv
import io
import os
import shutil
import json
import requests
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
# Permanent dataset storage
# Permanent dataset storage
UPLOAD_FOLDER = Path(__file__).parent / "data" / "processed"
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
app = FastAPI(title="SentinelAI Backend")
# LM Studio Qwen3 configuration
LM_STUDIO_URL = "http://localhost:1235/v1/chat/completions"
AI_MODEL = "qwen3-4b"
# Saved phishing dataset location
PHISHING_FILE = UPLOAD_FOLDER / "phishing_demo.json"
def save_dataset(file: UploadFile, filename: str):
    file_path = UPLOAD_FOLDER / filename

    file.file.seek(0)

    with open(file_path, "wb") as destination:
        shutil.copyfileobj(file.file, destination)

    file.file.seek(0)

    return file_path
# Allow frontend website to communicate with Python
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Login dataset location
DATA_FOLDER = Path(__file__).parent / "data" / "processed"
LOGIN_FILE = DATA_FOLDER / "login_demo.json"


@app.get("/")
def home():
    return {
        "message": "Welcome to SentinelAI!",
        "status": "Backend is running"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "project": "SentinelAI"
    }


@app.get("/investigate/login")
def investigate_login():

    # Read processed login records
    with open(LOGIN_FILE, "r", encoding="utf-8") as file:
        logs = json.load(file)

    failed_attempts = {}

    # Count failed login attempts by IP
    for log in logs:
        ip = log.get("IP Address")
        success = log.get("Login Successful")

        if success is False and ip:
            failed_attempts[ip] = failed_attempts.get(ip, 0) + 1

    # Find IPs with repeated failures
    suspicious_ips = []

    for ip, count in failed_attempts.items():
        if count >= 2:
            suspicious_ips.append({
                "ip_address": ip,
                "failed_attempts": count,
                "risk": "Needs investigation"
            })

    # Count dataset labels
    attack_ip_count = sum(
        log.get("Is Attack IP") is True for log in logs
    )

    takeover_count = sum(
        log.get("Is Account Takeover") is True for log in logs
    )

    return {
        "total_login_records": len(logs),
        "failed_login_records": sum(
            log.get("Login Successful") is False for log in logs
        ),
        "attack_ip_records": attack_ip_count,
        "account_takeover_records": takeover_count,
        "suspicious_patterns": suspicious_ips,
        "message": "Login investigation completed"
    }
@app.post("/upload/login")
async def upload_login(file: UploadFile = File(...)):

    filename = (file.filename or "").lower()
    content = await file.read()

    try:
        text = content.decode("utf-8-sig")

        if filename.endswith(".json"):
            logs = json.loads(text)
        elif filename.endswith(".csv"):
            logs = list(csv.DictReader(io.StringIO(text)))
        else:
            raise HTTPException(
                status_code=400,
                detail="Only JSON and CSV files are supported."
            )

        if not isinstance(logs, list) or not logs:
            raise HTTPException(
                status_code=400,
                detail="Dataset is empty or invalid."
            )

        required_columns = [
            "User ID",
            "IP Address",
            "Login Successful",
            "Is Attack IP",
            "Is Account Takeover"
        ]

        users = {}

        for log in logs:
            if not isinstance(log, dict):
                raise HTTPException(
                    status_code=400,
                    detail="Invalid record format."
                )

            missing = [
                col for col in required_columns if col not in log
            ]

            if missing:
                raise HTTPException(
                    status_code=400,
                    detail=f"Missing columns: {', '.join(missing)}"
                )

            if not str(log.get("User ID", "")).strip():
                raise HTTPException(
                    status_code=400,
                    detail="A record has an empty User ID."
                )

        def is_true(value):
            return str(value).strip().lower() == "true"

        failed_count = 0
        attack_count = 0
        takeover_count = 0

        for log in logs:

            user_id = str(log["User ID"]).strip()
            ip = str(log.get("IP Address", "")).strip()

            if user_id not in users:
                users[user_id] = {
                    "user_id": user_id,
                    "failed_attempts": 0,
                    "attack_ip_events": 0,
                    "takeover_events": 0,
                    "suspicious_ips": set()
                }

            user = users[user_id]

            failed = not is_true(log.get("Login Successful"))
            attack_ip = is_true(log.get("Is Attack IP"))
            takeover = is_true(log.get("Is Account Takeover"))

            if failed:
                failed_count += 1
                user["failed_attempts"] += 1

            if attack_ip:
                attack_count += 1
                user["attack_ip_events"] += 1

                if ip:
                    user["suspicious_ips"].add(ip)

            if takeover:
                takeover_count += 1
                user["takeover_events"] += 1

        suspicious_users = []

        for user in users.values():

            reasons = []

            if user["failed_attempts"] >= 2:
                reasons.append("Repeated failed login attempts")

            if user["attack_ip_events"] > 0:
                reasons.append(
                    "Login records involving attack-labelled IP"
                )

            if user["takeover_events"] > 0:
                reasons.append(
                    "Account takeover label present in dataset"
                )

            if not reasons:
                continue

            if (
                user["takeover_events"] > 0
                or (
                    user["attack_ip_events"] > 0
                    and user["failed_attempts"] >= 2
                )
            ):
                risk = "High"
            else:
                risk = "Medium"

            suspicious_users.append({
                "user_id": user["user_id"],
                "failed_attempts": user["failed_attempts"],
                "attack_ip_events": user["attack_ip_events"],
                "takeover_events": user["takeover_events"],
                "suspicious_ips": sorted(user["suspicious_ips"]),
                "reasons": reasons,
                "risk": risk
            })

        suspicious_users.sort(
            key=lambda user: (
                user["risk"] == "High",
                user["failed_attempts"]
            ),
            reverse=True
        )

        login_alerts = len(suspicious_users)

        # Save dataset permanently after successful analysis
        save_dataset(file, "login_demo.json")

        return {
            "filename": file.filename,
            "total_records": len(logs),
            "failed_logins": failed_count,
            "attack_ip_records": attack_count,
            "account_takeover_records": takeover_count,
            "total_users": len(users),
            "suspicious_user_count": login_alerts,
            "login_alerts": login_alerts,
            "total_alerts": login_alerts,
            "suspicious_users": suspicious_users,
            "message": "Login dataset analysed successfully."
        }

    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Unable to read file encoding."
        )

    except json.JSONDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON file."
        )


@app.post("/upload/phishing")
async def upload_phishing(file: UploadFile = File(...)):

    filename = (file.filename or "").lower()
    content = await file.read()

    try:
        text = content.decode("utf-8-sig")

        if filename.endswith(".json"):
            emails = json.loads(text)

        elif filename.endswith(".csv"):
            emails = list(csv.DictReader(io.StringIO(text)))

        else:
            raise HTTPException(
                status_code=400,
                detail="Only JSON and CSV files are supported."
            )

        if not isinstance(emails, list) or not emails:
            raise HTTPException(
                status_code=400,
                detail="Dataset is empty or invalid."
            )

        total_records = 0
        legitimate_count = 0
        phishing_count = 0
        phishing_samples = []

        for email in emails:

            if not isinstance(email, dict):
                continue

            email_text = str(
                email.get("text_combined", "")
            ).strip()

            label = str(email.get("label", "")).strip()

            if not email_text:
                continue

            if label not in ["0", "1"]:
                raise HTTPException(
                    status_code=400,
                    detail="Invalid label. Expected 0 or 1."
                )

            total_records += 1

            if label == "0":
                legitimate_count += 1

            else:
                phishing_count += 1

                # Store up to 400 phishing emails
                if len(phishing_samples) < 400:
                    phishing_samples.append({
                        "email_text": email_text[:1000],
                        "label": "Phishing"
                    })

        if total_records == 0:
            raise HTTPException(
                status_code=400,
                detail="No valid email records found."
            )

        # Save dataset permanently after successful analysis
        save_dataset(file, "phishing_data_processed.json")

        return {
            "filename": file.filename,
            "total_records": total_records,
            "legitimate_emails": legitimate_count,
            "phishing_emails": phishing_count,
            "phishing_samples": phishing_samples,
            "message": "Phishing dataset analysed successfully."
        }

    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Unable to read file encoding."
        )

    except json.JSONDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON file."
        )

@app.post("/ai/assess-risk")
async def assess_security_risk(
    login_files: list[UploadFile] | None = File(None),
    phishing_files: list[UploadFile] | None = File(None)
):
    login_files = login_files or []
    phishing_files = phishing_files or []

    # At least one dataset must be uploaded
    if not login_files and not phishing_files:
        raise HTTPException(
            status_code=400,
            detail="Upload at least one login or phishing dataset."
        )

    if len(login_files) > 5 or len(phishing_files) > 5:
        raise HTTPException(
            status_code=400,
            detail="Upload a maximum of 5 files per category."
        )

    login_records = []
    phishing_records = []
    uploaded_files = []

    # Read JSON or CSV files
    async def read_dataset(file):
        filename = (file.filename or "").lower()
        content = await file.read()

        try:
            text = content.decode("utf-8-sig")

            if filename.endswith(".json"):
                records = json.loads(text)

            elif filename.endswith(".csv"):
                records = list(csv.DictReader(io.StringIO(text)))

            else:
                raise HTTPException(
                    status_code=400,
                    detail=f"Unsupported file format: {filename}"
                )

            if not isinstance(records, list):
                raise HTTPException(
                    status_code=400,
                    detail=f"{filename} must contain a list of records."
                )

            return [
                record for record in records
                if isinstance(record, dict)
            ]

        except UnicodeDecodeError:
            raise HTTPException(
                status_code=400,
                detail=f"Unable to read {filename}."
            )

        except json.JSONDecodeError:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid JSON in {filename}."
            )

    # Read login datasets if provided
    for file in login_files:
        records = await read_dataset(file)
        login_records.extend(records)
        uploaded_files.append(file.filename)

    # Read phishing datasets if provided
    for file in phishing_files:
        records = await read_dataset(file)
        phishing_records.extend(records)
        uploaded_files.append(file.filename)

    if login_files and not login_records:
        raise HTTPException(
            status_code=400,
            detail="The uploaded login datasets contain no valid records."
        )

    if phishing_files and not phishing_records:
        raise HTTPException(
            status_code=400,
            detail="The uploaded phishing datasets contain no valid records."
        )

    # --------------------------------
    # SELECT ONLY FIRST 5 RECORDS
    # --------------------------------

        print("Total login records:", len(login_records))
    print("Total phishing records:", len(phishing_records))

    def is_true(value):
        return str(value).strip().lower() in [
            "true", "1", "yes"
        ]

    # --------------------------------
    # 1. LOGIN DATASET ANALYSIS
    # --------------------------------

    login_findings = []

    for record in login_records:

        takeover = is_true(
            record.get("Is Account Takeover")
        )

        attack_ip = is_true(
            record.get("Is Attack IP")
        )

        failed = not is_true(
            record.get("Login Successful")
        )

        if takeover or attack_ip:
            risk = "HIGH"

            if takeover and attack_ip:
                reason = "Account takeover and attack IP indicators detected."
            elif takeover:
                reason = "Account takeover indicator detected."
            else:
                reason = "Attack-labelled IP detected."

        elif failed:
            risk = "MEDIUM"
            reason = "Failed login attempt detected."

        else:
            risk = "LOW"
            reason = "No specified suspicious login indicators."

        login_findings.append({
            "type": "Login",
            "user_id": str(record.get("User ID", "Unknown")),
            "ip_address": str(record.get("IP Address", "Unknown")),
            "country": str(record.get("Country", "Unknown")),
            "timestamp": str(
                record.get("Login Timestamp", "Unknown")
            ),
            "risk": risk,
            "reason": reason
        })

    # --------------------------------
    # 2. PHISHING DATASET ANALYSIS
    # --------------------------------

    phishing_findings = []

    for email in phishing_records:

        email_text = str(
            email.get("text_combined", "")
        ).strip()

        label = str(
            email.get("label", "")
        ).strip()

        if not email_text or label not in ["0", "1"]:
            continue

        if label == "1":
            risk = "HIGH"
            reason = "Email is labelled as phishing."

        else:
            risk = "LOW"
            reason = "Email is labelled as legitimate."

        phishing_findings.append({
            "type": "Phishing Email",
            "email_text": email_text[:500],
            "risk": risk,
            "reason": reason
        })

    if phishing_files and not phishing_findings:
        raise HTTPException(
            status_code=400,
            detail="No valid phishing email records were found. Check text_combined and label fields."
        )

    # --------------------------------
    # 3. CROSS-DATASET CORRELATION
    # Only possible when both are uploaded
    # --------------------------------

    correlations = []

    if login_files and phishing_files:

        suspicious_logins = [
            item for item in login_findings
            if item["risk"] in ["HIGH", "MEDIUM"]
        ]

        phishing_emails = [
            item for item in phishing_findings
            if item["risk"] == "HIGH"
        ]

        for login in suspicious_logins:

            login_ip = login["ip_address"]

            if login_ip == "Unknown":
                continue

            for email in phishing_emails:

                email_text = email["email_text"]

                if login_ip in email_text:
                    correlations.append({
                        "login_ip": login_ip,
                        "login_user": login["user_id"],
                        "finding": (
                            "The phishing email contains an IP address "
                            "also present in suspicious login activity."
                        )
                    })

    # --------------------------------
    # 4. COMBINE FINDINGS
    # --------------------------------

    all_findings = login_findings + phishing_findings

    high_count = sum(
        item["risk"] == "HIGH" for item in all_findings
    )

    medium_count = sum(
        item["risk"] == "MEDIUM" for item in all_findings
    )

    low_count = sum(
        item["risk"] == "LOW" for item in all_findings
    )
    print("Total processed records:", len(all_findings))
    print("HIGH risk records:", high_count)
    print("MEDIUM risk records:", medium_count)
    print("LOW risk records:", low_count)

    # Overall risk calculation
    if high_count > 0 or correlations:
        overall_risk = "HIGH"

    elif medium_count > 0:
        overall_risk = "MEDIUM"

    else:
        overall_risk = "LOW"

    # --------------------------------
    # 5. DETERMINE ASSESSMENT TYPE
    # --------------------------------

    if login_files and phishing_files:
        assessment_type = "Combined Login and Phishing Assessment"

    elif login_files:
        assessment_type = "Login Security Assessment"

    else:
        assessment_type = "Phishing Security Assessment"

    # --------------------------------
    # 6. PREPARE AI EVIDENCE
    # --------------------------------

    # --------------------------------
    # 6. PREPARE AI EVIDENCE
    # --------------------------------

    # Select only the first 5 records for Qwen3
    ai_findings = all_findings[:5]

    evidence = {
        "assessment_type": assessment_type,
        "findings": ai_findings,
        "correlations": correlations
    }

    # --------------------------------
    # 7. QWEN3 AI REPORT
    # --------------------------------

    total_records_for_report = len(ai_findings)

    ai_high_count = sum(
        item["risk"] == "HIGH" for item in ai_findings
    )

    ai_medium_count = sum(
        item["risk"] == "MEDIUM" for item in ai_findings
    )

    ai_low_count = sum(
        item["risk"] == "LOW" for item in ai_findings
    )

    if total_records_for_report > 0:
        high_percentage = (ai_high_count / total_records_for_report) * 100
        medium_percentage = (ai_medium_count / total_records_for_report) * 100
        low_percentage = (ai_low_count / total_records_for_report) * 100
    else:
        high_percentage = 0
        medium_percentage = 0
        low_percentage = 0
    prompt = f"""
You are SentinelAI, a professional cybersecurity risk assessment agent.

Generate a clear and accurate security assessment using ONLY
the statistics and information provided below.

ASSESSMENT TYPE:
{assessment_type}

LOGIN RECORDS ANALYSED:
{len(login_findings)}

PHISHING EMAILS ANALYSED:
{len(phishing_findings)}

TOTAL RECORDS ANALYSED:
{total_records_for_report}

RISK DISTRIBUTION:

HIGH RISK:
{high_count} records ({high_percentage:.1f}%)

MEDIUM RISK:
{medium_count} records ({medium_percentage:.1f}%)

LOW RISK:
{low_count} records ({low_percentage:.1f}%)

OVERALL RULE-BASED RISK:
{overall_risk}

CROSS-DATASET INDICATOR MATCHES:
{len(correlations)}

IMPORTANT REPORTING RULES:

1. Use the exact counts and percentages provided above.
2. Never calculate or change these statistics yourself.
3. Never invent security incidents or indicators.
4. Never include personal identifiers, user IDs, email addresses, or IP addresses.
5. Do not describe an event as a confirmed attack without proof.
6. Explain that indicator matches are potential correlations, not proof of a breach.
7. Do not claim brute-force attacks or account compromise without evidence.
8. If detailed evidence is unavailable, state that clearly.
9. Make recommendations relevant to the assessment type.
10. Do not contradict the supplied statistics or overall risk.

WRITE THE REPORT USING THESE FIVE SECTIONS:

1. Overall Risk Assessment
2. Identified Security Threats
3. Important Findings
4. Potential Security Impact
5. Recommended Security Actions

Use professional language, clear Markdown headings,
and concise bullet points.
    """
    try:
        response = requests.post(
            LM_STUDIO_URL,
            headers={"Content-Type": "application/json"},
            json={
                "model": AI_MODEL,
                "messages": [
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                "temperature": 0.3
            },
            timeout=300
        )

        response.raise_for_status()

        ai_data = response.json()
        risk_report = ai_data["choices"][0]["message"]["content"]

    except requests.exceptions.RequestException as e:
        raise HTTPException(
            status_code=503,
            detail=f"Qwen3 connection failed: {str(e)}"
        )

    except (KeyError, IndexError, ValueError):
        raise HTTPException(
            status_code=502,
            detail="Invalid response received from Qwen3."
        )

    return {
        "assessment_type": assessment_type,
        "risk_level": overall_risk,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "total_records": total_records_for_report,
        "login_findings": login_findings,
        "phishing_findings": phishing_findings,
        "correlations": correlations,
        "risk_report": risk_report,
        "message": "Risk assessment completed successfully."
    }