"""
AI-Based Resume Ranking and Candidate Filtering Platform
------------------------------------------------------
Backend built with Python Flask and Boto3 for AWS integration:
  - Amazon DynamoDB (Users, Jobs, Candidates, Upload History)
  - Amazon SNS (Recruiter alerts & email subscriptions)
  - AWS IAM (STS caller identity & least-privilege role support)
  - Amazon EC2 (Production server & /health endpoint support)
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from functools import wraps
import hashlib
import hmac
import io
import json
import os
import re
import socket
import uuid
import xml.etree.ElementTree as ET
import zipfile

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from dotenv import load_dotenv
from flask import Flask, jsonify, make_response, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

# Optional third-party libraries (declared in requirements.txt)
try:
    import bcrypt  # type: ignore
except ImportError:
    bcrypt = None

try:
    import jwt  # type: ignore
except ImportError:
    jwt = None

try:
    from pypdf import PdfReader  # type: ignore
except ImportError:
    PdfReader = None


# ---------------------------------------------------------------------------
# Application & AWS Configuration
# ---------------------------------------------------------------------------
load_dotenv()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB max upload size

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "dev-resume-rank-secret-change-in-prod")
JWT_EXPIRATION_HOURS = int(os.getenv("JWT_EXPIRATION_HOURS", "24"))

AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
USERS_TABLE_NAME = os.getenv("DYNAMODB_USERS_TABLE", "ResumeRank_Users")
JOBS_TABLE_NAME = os.getenv("DYNAMODB_JOBS_TABLE", "ResumeRank_Jobs")
CANDIDATES_TABLE_NAME = os.getenv("DYNAMODB_CANDIDATES_TABLE", "ResumeRank_Candidates")
HISTORY_TABLE_NAME = os.getenv("DYNAMODB_HISTORY_TABLE", "ResumeRank_UploadHistory")
SNS_TOPIC_ARN = os.getenv("SNS_TOPIC_ARN", "").strip()
LOCAL_DEMO_MODE = os.getenv("LOCAL_DEMO_MODE", "false").lower() in ("1", "true", "yes")

LOCAL_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "local_db.json")


def _build_aws_clients():
    """Initialize Boto3 clients/resources safely for DynamoDB, SNS, and STS (IAM)."""
    if LOCAL_DEMO_MODE:
        return None, None, None
    try:
        dynamodb_res = boto3.resource("dynamodb", region_name=AWS_REGION)
        sns_cli = boto3.client("sns", region_name=AWS_REGION)
        sts_cli = boto3.client("sts", region_name=AWS_REGION)
        return dynamodb_res, sns_cli, sts_cli
    except Exception:
        return None, None, None


dynamodb, sns_client, sts_client = _build_aws_clients()


# ---------------------------------------------------------------------------
# Security Helpers: Password Hashing (bcrypt) & JWT Tokens
# ---------------------------------------------------------------------------
def hash_password(plain_password: str) -> str:
    """Hash a password using bcrypt (with PBKDF2 fallback if bcrypt isn't installed)."""
    if bcrypt is not None:
        salt = bcrypt.gensalt()
        return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")
    return generate_password_hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against a bcrypt or Werkzeug hash."""
    if not hashed_password:
        return False
    if hashed_password.startswith("$2") and bcrypt is not None:
        try:
            return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
        except Exception:
            return False
    return check_password_hash(hashed_password, plain_password)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_jwt_token(user: dict) -> str:
    """Generate a signed HS256 JWT token for the authenticated user."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user["email"],
        "name": user.get("full_name", "Recruiter"),
        "role": user.get("role", "recruiter"),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=JWT_EXPIRATION_HOURS)).timestamp()),
    }
    if jwt is not None:
        token = jwt.encode(payload, JWT_SECRET_KEY, algorithm="HS256")
        return token.decode("utf-8") if isinstance(token, bytes) else token

    header_b64 = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(JWT_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def decode_jwt_token(token: str) -> dict | None:
    """Verify and decode a JWT token; return None if invalid or expired."""
    if not token:
        return None
    if jwt is not None:
        try:
            return jwt.decode(token, JWT_SECRET_KEY, algorithms=["HS256"])
        except Exception:
            return None

    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(JWT_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(_b64url_decode(sig_b64), expected_sig):
            return None
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if payload.get("exp", 0) < int(datetime.now(timezone.utc).timestamp()):
            return None
        return payload
    except Exception:
        return None


def get_current_user() -> dict | None:
    """Extract authenticated user payload from Authorization header or cookie."""
    auth_header = request.headers.get("Authorization", "")
    token = ""
    if auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1].strip()
    if not token:
        token = request.cookies.get("access_token", "")
    return decode_jwt_token(token)


def login_required(fn):
    """Protect API routes with JWT verification."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            return jsonify({"error": "Authentication required. Please log in."}), 401
        request.current_user = user  # type: ignore[attr-defined]
        return fn(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# DynamoDB Storage Layer (with graceful Local JSON fallback for offline dev)
# ---------------------------------------------------------------------------
TABLE_KEY_MAP = {
    USERS_TABLE_NAME: "email",
    JOBS_TABLE_NAME: "job_id",
    CANDIDATES_TABLE_NAME: "candidate_id",
    HISTORY_TABLE_NAME: "upload_id",
}


def to_dynamodb_types(obj):
    """Recursively convert floats to Decimal so Boto3 DynamoDB accepts them."""
    if isinstance(obj, float):
        return Decimal(str(round(obj, 2)))
    if isinstance(obj, dict):
        return {k: to_dynamodb_types(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [to_dynamodb_types(v) for v in obj]
    return obj


def from_dynamodb_types(obj):
    """Recursively convert DynamoDB Decimal values back to int/float for JSON."""
    if isinstance(obj, Decimal):
        return int(obj) if obj % 1 == 0 else float(obj)
    if isinstance(obj, dict):
        return {k: from_dynamodb_types(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [from_dynamodb_types(v) for v in obj]
    return obj


def _load_local_db() -> dict:
    if not os.path.exists(LOCAL_DB_PATH):
        return {t: {} for t in TABLE_KEY_MAP}
    try:
        with open(LOCAL_DB_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        for table in TABLE_KEY_MAP:
            data.setdefault(table, {})
        return data
    except Exception:
        return {t: {} for t in TABLE_KEY_MAP}


def _save_local_db(data: dict) -> None:
    with open(LOCAL_DB_PATH, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


class DataStore:
    """Unified CRUD interface backed by Amazon DynamoDB via Boto3, with local JSON fallback."""

    def __init__(self):
        self.last_mode = "local_demo" if LOCAL_DEMO_MODE else "aws_dynamodb"
        self.last_error = "LOCAL_DEMO_MODE enabled" if LOCAL_DEMO_MODE else ""

    def _can_use_dynamodb(self) -> bool:
        return dynamodb is not None and not LOCAL_DEMO_MODE

    def put_item(self, table_name: str, item: dict) -> dict:
        key_name = TABLE_KEY_MAP[table_name]
        if self._can_use_dynamodb():
            try:
                table = dynamodb.Table(table_name)
                table.put_item(Item=to_dynamodb_types(item))
                self.last_mode = "aws_dynamodb"
                self.last_error = ""
                return item
            except (NoCredentialsError, ClientError, BotoCoreError) as exc:
                self.last_mode = "local_fallback"
                self.last_error = str(exc)

        db = _load_local_db()
        db.setdefault(table_name, {})[str(item[key_name])] = item
        _save_local_db(db)
        return item

    def get_item(self, table_name: str, key_value: str) -> dict | None:
        key_name = TABLE_KEY_MAP[table_name]
        if self._can_use_dynamodb():
            try:
                table = dynamodb.Table(table_name)
                resp = table.get_item(Key={key_name: key_value})
                self.last_mode = "aws_dynamodb"
                self.last_error = ""
                item = resp.get("Item")
                return from_dynamodb_types(item) if item else None
            except (NoCredentialsError, ClientError, BotoCoreError) as exc:
                self.last_mode = "local_fallback"
                self.last_error = str(exc)

        db = _load_local_db()
        return db.get(table_name, {}).get(str(key_value))

    def scan_all(self, table_name: str) -> list[dict]:
        if self._can_use_dynamodb():
            try:
                table = dynamodb.Table(table_name)
                items = []
                resp = table.scan()
                items.extend(resp.get("Items", []))
                while "LastEvaluatedKey" in resp:
                    resp = table.scan(ExclusiveStartKey=resp["LastEvaluatedKey"])
                    items.extend(resp.get("Items", []))
                self.last_mode = "aws_dynamodb"
                self.last_error = ""
                return [from_dynamodb_types(i) for i in items]
            except (NoCredentialsError, ClientError, BotoCoreError) as exc:
                self.last_mode = "local_fallback"
                self.last_error = str(exc)

        db = _load_local_db()
        return list(db.get(table_name, {}).values())

    def update_fields(self, table_name: str, key_value: str, updates: dict) -> dict | None:
        key_name = TABLE_KEY_MAP[table_name]
        if self._can_use_dynamodb():
            try:
                table = dynamodb.Table(table_name)
                expr_parts = []
                expr_names = {}
                expr_values = {}
                for idx, (field, val) in enumerate(updates.items()):
                    name_ph = f"#f{idx}"
                    val_ph = f":v{idx}"
                    expr_parts.append(f"{name_ph} = {val_ph}")
                    expr_names[name_ph] = field
                    expr_values[val_ph] = to_dynamodb_types(val)

                resp = table.update_item(
                    Key={key_name: key_value},
                    UpdateExpression="SET " + ", ".join(expr_parts),
                    ExpressionAttributeNames=expr_names,
                    ExpressionAttributeValues=expr_values,
                    ReturnValues="ALL_NEW",
                )
                self.last_mode = "aws_dynamodb"
                self.last_error = ""
                return from_dynamodb_types(resp.get("Attributes"))
            except (NoCredentialsError, ClientError, BotoCoreError) as exc:
                self.last_mode = "local_fallback"
                self.last_error = str(exc)

        db = _load_local_db()
        record = db.get(table_name, {}).get(str(key_value))
        if not record:
            return None
        record.update(updates)
        _save_local_db(db)
        return record

    def delete_item(self, table_name: str, key_value: str) -> bool:
        key_name = TABLE_KEY_MAP[table_name]
        if self._can_use_dynamodb():
            try:
                table = dynamodb.Table(table_name)
                table.delete_item(Key={key_name: key_value})
                self.last_mode = "aws_dynamodb"
                self.last_error = ""
                return True
            except (NoCredentialsError, ClientError, BotoCoreError) as exc:
                self.last_mode = "local_fallback"
                self.last_error = str(exc)

        db = _load_local_db()
        existed = str(key_value) in db.get(table_name, {})
        db.get(table_name, {}).pop(str(key_value), None)
        _save_local_db(db)
        return existed


store = DataStore()


# ---------------------------------------------------------------------------
# Amazon SNS & AWS IAM Helpers
# ---------------------------------------------------------------------------
def publish_sns_notification(subject: str, message: str) -> dict:
    """Publish a recruiter notification to Amazon SNS via Boto3."""
    if LOCAL_DEMO_MODE or sns_client is None:
        return {"sent": False, "mode": "demo", "detail": "Local demo mode active; SNS skipped."}
    if not SNS_TOPIC_ARN:
        return {"sent": False, "mode": "unconfigured", "detail": "SNS_TOPIC_ARN is not configured in .env."}

    try:
        resp = sns_client.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject[:100],
            Message=message,
        )
        return {
            "sent": True,
            "mode": "aws_sns",
            "message_id": resp.get("MessageId", ""),
            "detail": f"Published to SNS Topic ({resp.get('MessageId', 'ok')})",
        }
    except (NoCredentialsError, ClientError, BotoCoreError) as exc:
        return {"sent": False, "mode": "error", "detail": str(exc)}


def get_aws_infrastructure_status() -> dict:
    """Inspect IAM identity, DynamoDB tables, SNS topic, and EC2 host info."""
    iam_info = {"connected": False, "account": None, "arn": None, "note": "Not checked"}
    tables_status = {}
    sns_status = {"configured": bool(SNS_TOPIC_ARN), "topic_arn": SNS_TOPIC_ARN or None, "reachable": False}

    if LOCAL_DEMO_MODE:
        iam_info["note"] = "LOCAL_DEMO_MODE=true"
    elif sts_client is not None:
        try:
            ident = sts_client.get_caller_identity()
            iam_info = {
                "connected": True,
                "account": ident.get("Account"),
                "arn": ident.get("Arn"),
                "user_id": ident.get("UserId"),
                "note": "IAM credentials / EC2 Instance Profile active",
            }
        except (NoCredentialsError, ClientError, BotoCoreError) as exc:
            iam_info = {"connected": False, "account": None, "arn": None, "note": str(exc)}

    if dynamodb is not None and not LOCAL_DEMO_MODE:
        for table_name in TABLE_KEY_MAP:
            try:
                tbl = dynamodb.Table(table_name)
                tables_status[table_name] = tbl.table_status
            except (NoCredentialsError, ClientError, BotoCoreError) as exc:
                tables_status[table_name] = f"Unavailable ({type(exc).__name__})"
    else:
        for table_name in TABLE_KEY_MAP:
            tables_status[table_name] = "Local JSON Fallback"

    if sns_client is not None and SNS_TOPIC_ARN and not LOCAL_DEMO_MODE:
        try:
            attrs = sns_client.get_topic_attributes(TopicArn=SNS_TOPIC_ARN).get("Attributes", {})
            sns_status["reachable"] = True
            sns_status["subscriptions_confirmed"] = attrs.get("SubscriptionsConfirmed", "0")
        except (NoCredentialsError, ClientError, BotoCoreError) as exc:
            sns_status["error"] = str(exc)

    return {
        "region": AWS_REGION,
        "storage_mode": store.last_mode,
        "storage_note": store.last_error,
        "iam": iam_info,
        "dynamodb_tables": tables_status,
        "sns": sns_status,
        "ec2_host": {
            "hostname": socket.gethostname(),
            "runtime": "Python Flask / WSGI",
        },
    }


# ---------------------------------------------------------------------------
# AI Resume Parsing, Skill Extraction & Scoring Engine
# ---------------------------------------------------------------------------
SKILL_CATALOG = {
    "Cloud & AWS": [
        "AWS", "Amazon S3", "S3", "AWS Lambda", "Lambda", "DynamoDB", "Amazon DynamoDB",
        "API Gateway", "EC2", "Amazon EC2", "SNS", "Amazon SNS", "IAM", "AWS IAM",
        "CloudWatch", "AWS SAM", "CloudFormation", "Terraform", "Docker", "Kubernetes",
    ],
    "Backend & APIs": [
        "Python", "Flask", "Django", "FastAPI", "Boto3", "Node.js", "Express", "Java",
        "Spring Boot", "REST API", "GraphQL", "JWT", "bcrypt", "SQL", "PostgreSQL",
        "MySQL", "MongoDB", "Redis", "Microservices",
    ],
    "Frontend & Web": [
        "React", "Vite", "Tailwind CSS", "JavaScript", "TypeScript", "HTML", "CSS",
        "Next.js", "Responsive Design", "Redux",
    ],
    "AI, Data & DevOps": [
        "Machine Learning", "NLP", "Natural Language Processing", "Scikit-learn",
        "Pandas", "NumPy", "TensorFlow", "PyTorch", "CI/CD", "GitHub Actions",
        "Git", "Linux", "Serverless", "Unit Testing", "Pytest",
    ],
}

# Normalize aliases to canonical skill names for accurate matching
SKILL_ALIASES = {
    "amazon s3": "S3",
    "aws lambda": "Lambda",
    "amazon dynamodb": "DynamoDB",
    "amazon ec2": "EC2",
    "amazon sns": "SNS",
    "aws iam": "IAM",
    "natural language processing": "NLP",
    "tailwind": "Tailwind CSS",
    "reactjs": "React",
    "postgres": "PostgreSQL",
}

ALL_SKILLS = []
for category_skills in SKILL_CATALOG.values():
    for sk in category_skills:
        canonical = SKILL_ALIASES.get(sk.lower(), sk)
        if canonical not in ALL_SKILLS:
            ALL_SKILLS.append(canonical)


def extract_text_from_upload(file_storage) -> str:
    """Extract plain text from .txt, .md, .pdf, or .docx uploads."""
    filename = (file_storage.filename or "").lower()
    raw_bytes = file_storage.read()
    if not raw_bytes:
        return ""

    if filename.endswith(".pdf"):
        if PdfReader is None:
            raise ValueError("PDF support requires 'pypdf'. Install requirements.txt or upload .txt/.docx.")
        reader = PdfReader(io.BytesIO(raw_bytes))
        pages = [page.extract_text() or "" for page in reader.pages]
        return "\n".join(pages).strip()

    if filename.endswith(".docx"):
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            xml_content = zf.read("word/document.xml")
        root = ET.fromstring(xml_content)
        text_nodes = [elem.text for elem in root.iter() if elem.tag.endswith("}t") and elem.text]
        return " ".join(text_nodes).strip()

    # Default for .txt, .md, .csv, etc.
    return raw_bytes.decode("utf-8", errors="ignore").strip()


def extract_skills(text: str) -> list[str]:
    """Detect technical and cloud skills using boundary-aware regex matching."""
    lowered = text.lower()
    found: list[str] = []

    for category_skills in SKILL_CATALOG.values():
        for raw_skill in category_skills:
            pattern = r"(?<![a-z0-9])" + re.escape(raw_skill.lower()) + r"(?![a-z0-9])"
            if re.search(pattern, lowered):
                canonical = SKILL_ALIASES.get(raw_skill.lower(), raw_skill)
                if canonical not in found:
                    found.append(canonical)
    return found


def extract_experience_years(text: str) -> float:
    """Estimate years of professional experience from resume text."""
    matches = re.findall(r"(\d+(?:\.\d+)?)\s*\+?\s*(?:years?|yrs?)(?:\s+of\s+experience)?", text, flags=re.I)
    if matches:
        values = [float(m) for m in matches if 0 < float(m) <= 40]
        if values:
            return round(max(values), 1)

    # Fallback: look for year spans like 2020 - 2025 or 2021 - Present
    current_year = datetime.now(timezone.utc).year
    spans = re.findall(r"(20\d{2}|19\d{2})\s*[-–to]+\s*(20\d{2}|present|current)", text, flags=re.I)
    total = 0
    for start_str, end_str in spans:
        start_y = int(start_str)
        end_y = current_year if end_str.lower() in ("present", "current") else int(end_str)
        if 1990 <= start_y <= end_y <= current_year + 1:
            total += max(1, end_y - start_y)
    return float(min(total, 25))


def extract_education(text: str) -> str:
    """Identify highest academic degree mentioned in resume."""
    patterns = [
        (r"\b(ph\.?d|doctorate)\b", "Ph.D. / Doctorate"),
        (r"\b(m\.?s\.?|m\.?tech|m\.?sc|master(?:'s)?|mba)\b", "Master's Degree"),
        (r"\b(b\.?s\.?|b\.?tech|b\.?e\.?|b\.?sc|bachelor(?:'s)?)\b", "Bachelor's Degree"),
        (r"\b(associate|diploma|bootcamp)\b", "Diploma / Certification"),
    ]
    for pat, label in patterns:
        if re.search(pat, text, flags=re.I):
            return label
    return "Not Specified"


def extract_candidate_name(text: str, filename: str) -> str:
    """Infer candidate name from top lines of resume or fallback to filename."""
    skip_words = {"resume", "curriculum", "vitae", "cv", "profile", "summary", "contact"}
    for line in text.splitlines()[:8]:
        cleaned = re.sub(r"[^A-Za-z\s\.\-']", "", line).strip()
        words = cleaned.split()
        if 2 <= len(words) <= 4 and all(w.lower() not in skip_words for w in words):
            if len(cleaned) <= 45:
                return cleaned.title()

    base = os.path.splitext(os.path.basename(filename))[0]
    base = re.sub(r"[_\-]+", " ", base).strip()
    return base.title() if base else "Unnamed Candidate"


def analyze_and_score_resume(text: str, filename: str, job: dict) -> dict:
    """Parse resume text, extract candidate attributes, and compute AI match score."""
    email_match = re.search(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", text)
    phone_match = re.search(r"(?:\+?\d{1,3}[\s\-]?)?(?:\(?\d{3}\)?[\s\-]?)\d{3}[\s\-]?\d{4}", text)

    candidate_name = extract_candidate_name(text, filename)
    candidate_email = email_match.group(0) if email_match else "not-provided@example.com"
    candidate_phone = phone_match.group(0).strip() if phone_match else "Not provided"
    experience_years = extract_experience_years(text)
    education = extract_education(text)
    extracted_skills = extract_skills(text)

    req_skills = [SKILL_ALIASES.get(s.lower(), s) for s in job.get("required_skills", [])]
    pref_skills = [SKILL_ALIASES.get(s.lower(), s) for s in job.get("preferred_skills", [])]
    min_exp = float(job.get("min_experience", 1))

    extracted_lower = {s.lower() for s in extracted_skills}
    matched_required = [s for s in req_skills if s.lower() in extracted_lower]
    missing_required = [s for s in req_skills if s.lower() not in extracted_lower]
    matched_preferred = [s for s in pref_skills if s.lower() in extracted_lower]

    # Weighted Scoring Formula (100 points total)
    req_ratio = (len(matched_required) / len(req_skills)) if req_skills else 1.0
    pref_ratio = (len(matched_preferred) / len(pref_skills)) if pref_skills else 0.5
    exp_ratio = min(1.0, experience_years / max(min_exp, 1.0)) if experience_years > 0 else 0.25

    impact_signals = len(re.findall(r"\b(\d+%|aws certified|led|architected|deployed|automated|scalable)\b", text, flags=re.I))
    quality_ratio = min(1.0, (0.4 if len(text) > 300 else 0.2) + (impact_signals * 0.15))

    req_points = round(req_ratio * 55, 1)
    pref_points = round(pref_ratio * 20, 1)
    exp_points = round(exp_ratio * 15, 1)
    qual_points = round(quality_ratio * 10, 1)
    total_score = round(min(100.0, req_points + pref_points + exp_points + qual_points), 1)

    if total_score >= 80:
        tier = "Top Match"
    elif total_score >= 65:
        tier = "Strong Fit"
    elif total_score >= 45:
        tier = "Potential Review"
    else:
        tier = "Low Match"

    strengths_text = ", ".join(matched_required[:5]) if matched_required else "general technical background"
    gaps_text = ", ".join(missing_required[:4]) if missing_required else "none of the core required skills"
    ai_summary = (
        f"{candidate_name} scored {total_score}% ({tier}) for {job.get('title', 'the target role')} "
        f"with {experience_years} yrs experience and {education}. "
        f"Key matched skills: {strengths_text}. Missing required skills: {gaps_text}."
    )

    return {
        "candidate_name": candidate_name,
        "candidate_email": candidate_email,
        "candidate_phone": candidate_phone,
        "experience_years": experience_years,
        "education": education,
        "extracted_skills": extracted_skills,
        "matched_skills": matched_required + [s for s in matched_preferred if s not in matched_required],
        "missing_skills": missing_required,
        "score": total_score,
        "score_breakdown": {
            "required_skills": req_points,
            "preferred_skills": pref_points,
            "experience": exp_points,
            "resume_quality": qual_points,
        },
        "rank_tier": tier,
        "ai_summary": ai_summary,
        "resume_excerpt": text[:2500],
    }


# ---------------------------------------------------------------------------
# Default / Sample Data Seeding
# ---------------------------------------------------------------------------
DEFAULT_JOBS = [
    {
        "job_id": "job-aws-cloud-eng",
        "title": "AWS Cloud & Serverless Engineer",
        "department": "Cloud Infrastructure",
        "min_experience": 2,
        "required_skills": ["AWS", "Lambda", "DynamoDB", "API Gateway", "S3", "IAM", "Python"],
        "preferred_skills": ["CloudWatch", "AWS SAM", "SNS", "EC2", "Docker"],
        "description": "Design and deploy secure serverless and EC2 workloads on AWS with DynamoDB and IAM.",
    },
    {
        "job_id": "job-python-flask-dev",
        "title": "Python Flask Backend Developer",
        "department": "Platform Engineering",
        "min_experience": 2,
        "required_skills": ["Python", "Flask", "Boto3", "DynamoDB", "REST API", "JWT"],
        "preferred_skills": ["bcrypt", "SNS", "EC2", "Git", "SQL"],
        "description": "Build scalable REST APIs using Flask, Boto3, JWT authentication, and AWS DynamoDB.",
    },
    {
        "job_id": "job-fullstack-ai",
        "title": "Full-Stack AI & React Developer",
        "department": "Product AI",
        "min_experience": 3,
        "required_skills": ["React", "JavaScript", "Python", "NLP", "AWS", "Tailwind CSS"],
        "preferred_skills": ["Vite", "Machine Learning", "DynamoDB", "CI/CD", "TypeScript"],
        "description": "Develop AI-powered web dashboards using React, Tailwind, Python NLP, and AWS.",
    },
]

SAMPLE_RESUMES = [
    {
        "filename": "Aarav_Mehta_Cloud_Architect.txt",
        "job_id": "job-aws-cloud-eng",
        "text": (
            "Aarav Mehta\n"
            "aarav.mehta@cloudmail.com | +1 (415) 555-0142\n"
            "Senior AWS Cloud Engineer with 5 years of experience designing serverless and EC2 architectures.\n"
            "Education: M.S. in Computer Science\n"
            "Skills: AWS, S3, Lambda, API Gateway, DynamoDB, IAM, CloudWatch, AWS SAM, Python, Boto3, SNS, EC2, Docker.\n"
            "Experience: Architected automated resume ingestion pipelines using S3 pre-signed URLs and AWS Lambda, "
            "reducing screening latency by 65%. AWS Certified Solutions Architect. Led IAM least-privilege migration."
        ),
    },
    {
        "filename": "Priya_Nair_Backend_Dev.txt",
        "job_id": "job-python-flask-dev",
        "text": (
            "Priya Nair\n"
            "priya.nair@devhub.io | +1 (206) 555-0198\n"
            "Python Backend Developer with 4 years of experience building Flask and FastAPI microservices.\n"
            "Education: B.Tech in Information Technology\n"
            "Skills: Python, Flask, Boto3, DynamoDB, REST API, JWT, bcrypt, SNS, EC2, PostgreSQL, Git, Unit Testing.\n"
            "Experience: Deployed scalable Flask APIs on Amazon EC2 integrated with DynamoDB and SNS alerts. "
            "Improved API response time by 40% and automated CI/CD testing."
        ),
    },
    {
        "filename": "Liam_Carter_Fullstack.txt",
        "job_id": "job-fullstack-ai",
        "text": (
            "Liam Carter\n"
            "liam.carter@webcraft.dev | +1 (646) 555-0115\n"
            "Full-Stack Engineer with 3.5 years of experience in React, Vite, Tailwind CSS, and Python NLP.\n"
            "Education: B.S. in Software Engineering\n"
            "Skills: React, Vite, Tailwind CSS, JavaScript, TypeScript, Python, NLP, Machine Learning, AWS, DynamoDB, CI/CD.\n"
            "Experience: Built interactive AI analytics dashboards with React and Python NLP models, "
            "scoring 98% recruiter satisfaction and cutting manual review effort by 55%."
        ),
    },
    {
        "filename": "Sofia_Gomez_Junior_Cloud.txt",
        "job_id": "job-aws-cloud-eng",
        "text": (
            "Sofia Gomez\n"
            "sofia.gomez@techstart.org | +1 (312) 555-0174\n"
            "Junior Cloud Analyst with 1.5 years of experience supporting AWS deployments.\n"
            "Education: Bachelor's in Computer Engineering\n"
            "Skills: AWS, S3, EC2, IAM, Python, Git, Linux, HTML, CSS.\n"
            "Experience: Assisted with EC2 monitoring via CloudWatch and wrote Python Boto3 scripts for S3 backups."
        ),
    },
    {
        "filename": "Marcus_Chen_Data_Ops.txt",
        "job_id": "job-python-flask-dev",
        "text": (
            "Marcus Chen\n"
            "marcus.chen@analyticspro.com | +1 (512) 555-0163\n"
            "Software & Data Engineer with 3 years of experience in Python, SQL, and REST services.\n"
            "Education: Master's in Data Science\n"
            "Skills: Python, Flask, SQL, Pandas, Scikit-learn, REST API, Docker, Git, AWS.\n"
            "Experience: Built internal Flask reporting tools and automated ETL pipelines processing 100k+ records daily."
        ),
    },
]


def ensure_default_jobs() -> list[dict]:
    """Ensure baseline job descriptions exist so recruiters can start immediately."""
    jobs = store.scan_all(JOBS_TABLE_NAME)
    if not jobs:
        now_iso = datetime.now(timezone.utc).isoformat()
        for job in DEFAULT_JOBS:
            item = {**job, "created_at": now_iso, "created_by": "system"}
            store.put_item(JOBS_TABLE_NAME, item)
            jobs.append(item)
    return jobs


# ---------------------------------------------------------------------------
# HTML Page Routes (All templates inside templates/, no static/ folder)
# ---------------------------------------------------------------------------
@app.route("/")
def home_page():
    user = get_current_user()
    return render_template("index.html", user=user)


@app.route("/auth")
def auth_page():
    user = get_current_user()
    if user:
        return redirect(url_for("dashboard_page"))
    return render_template("auth.html")


@app.route("/dashboard")
def dashboard_page():
    user = get_current_user()
    if not user:
        return redirect(url_for("auth_page"))
    return render_template("dashboard.html", user=user)


@app.route("/candidate/<candidate_id>")
def candidate_detail_page(candidate_id: str):
    user = get_current_user()
    if not user:
        return redirect(url_for("auth_page"))
    return render_template("candidate_detail.html", user=user, candidate_id=candidate_id)


# ---------------------------------------------------------------------------
# Health & AWS Infrastructure Status Endpoints
# ---------------------------------------------------------------------------
@app.route("/health", methods=["GET"])
def health_check():
    """Health check endpoint for Amazon EC2 / Application Load Balancer."""
    return jsonify({
        "status": "healthy",
        "service": "AI-Based Resume Ranking & Candidate Filtering Platform",
        "storage_mode": store.last_mode,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }), 200


@app.route("/api/aws/status", methods=["GET"])
@login_required
def aws_status():
    """Return live AWS IAM, DynamoDB, SNS, and EC2 status details."""
    return jsonify(get_aws_infrastructure_status()), 200


# ---------------------------------------------------------------------------
# Authentication API Endpoints (Register, Login, Demo Login, Logout)
# ---------------------------------------------------------------------------
@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    full_name = (data.get("full_name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not full_name or not email or len(password) < 6:
        return jsonify({"error": "Full name, valid email, and password (min 6 chars) are required."}), 400

    existing = store.get_item(USERS_TABLE_NAME, email)
    if existing:
        return jsonify({"error": "An account with this email already exists."}), 409

    user_item = {
        "email": email,
        "full_name": full_name,
        "password_hash": hash_password(password),
        "role": "recruiter",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    store.put_item(USERS_TABLE_NAME, user_item)
    token = create_jwt_token(user_item)

    resp = make_response(jsonify({
        "message": "Registration successful.",
        "token": token,
        "user": {"email": email, "full_name": full_name, "role": "recruiter"},
    }), 201)
    resp.set_cookie("access_token", token, httponly=True, samesite="Lax", max_age=JWT_EXPIRATION_HOURS * 3600)
    return resp


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    user = store.get_item(USERS_TABLE_NAME, email)
    if not user or not verify_password(password, user.get("password_hash", "")):
        return jsonify({"error": "Invalid email or password."}), 401

    token = create_jwt_token(user)
    resp = make_response(jsonify({
        "message": "Login successful.",
        "token": token,
        "user": {
            "email": user["email"],
            "full_name": user.get("full_name", "Recruiter"),
            "role": user.get("role", "recruiter"),
        },
    }), 200)
    resp.set_cookie("access_token", token, httponly=True, samesite="Lax", max_age=JWT_EXPIRATION_HOURS * 3600)
    return resp


@app.route("/api/auth/demo", methods=["POST"])
def api_demo_login():
    """Instant demo recruiter login for testing and evaluation."""
    demo_email = "recruiter@resumerank.ai"
    user = store.get_item(USERS_TABLE_NAME, demo_email)
    if not user:
        user = {
            "email": demo_email,
            "full_name": "Alex Morgan (Lead Recruiter)",
            "password_hash": hash_password("DemoPass123!"),
            "role": "recruiter",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        store.put_item(USERS_TABLE_NAME, user)

    token = create_jwt_token(user)
    resp = make_response(jsonify({
        "message": "Demo login successful.",
        "token": token,
        "user": {
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
        },
    }), 200)
    resp.set_cookie("access_token", token, httponly=True, samesite="Lax", max_age=JWT_EXPIRATION_HOURS * 3600)
    return resp


@app.route("/api/auth/logout", methods=["POST"])
def api_logout():
    resp = make_response(jsonify({"message": "Logged out successfully."}), 200)
    resp.delete_cookie("access_token")
    return resp


@app.route("/api/auth/me", methods=["GET"])
@login_required
def api_me():
    return jsonify({"user": request.current_user}), 200  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Jobs, Resumes, Candidates & Filtering API Endpoints
# ---------------------------------------------------------------------------
@app.route("/api/jobs", methods=["GET"])
@login_required
def api_list_jobs():
    jobs = ensure_default_jobs()
    jobs.sort(key=lambda j: j.get("title", ""))
    return jsonify({"jobs": jobs}), 200


@app.route("/api/jobs", methods=["POST"])
@login_required
def api_create_job():
    data = request.get_json(silent=True) or {}
    title = (data.get("title") or "").strip()
    department = (data.get("department") or "Engineering").strip()
    raw_exp = data.get("min_experience")
    try:
        min_exp = float(raw_exp) if raw_exp not in (None, "") else 1.0
    except (TypeError, ValueError):
        return jsonify({"error": "Minimum experience must be a valid number."}), 400
    req_raw = data.get("required_skills") or []
    pref_raw = data.get("preferred_skills") or []

    if isinstance(req_raw, str):
        req_skills = [s.strip() for s in req_raw.split(",") if s.strip()]
    else:
        req_skills = [str(s).strip() for s in req_raw if str(s).strip()]

    if isinstance(pref_raw, str):
        pref_skills = [s.strip() for s in pref_raw.split(",") if s.strip()]
    else:
        pref_skills = [str(s).strip() for s in pref_raw if str(s).strip()]

    if not title or not req_skills:
        return jsonify({"error": "Job title and at least one required skill are needed."}), 400

    job_item = {
        "job_id": f"job-{uuid.uuid4().hex[:8]}",
        "title": title,
        "department": department,
        "min_experience": min_exp,
        "required_skills": req_skills,
        "preferred_skills": pref_skills,
        "description": (data.get("description") or f"Screening role for {title}").strip(),
        "created_by": request.current_user["sub"],  # type: ignore[attr-defined]
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    store.put_item(JOBS_TABLE_NAME, job_item)
    return jsonify({"job": job_item, "message": "Job role created."}), 201


@app.route("/api/resumes/upload", methods=["POST"])
@login_required
def api_upload_resume():
    """Upload a resume file or pasted text, run AI extraction/ranking, save to DynamoDB & notify SNS."""
    ensure_default_jobs()
    job_id = (request.form.get("job_id") or "").strip()
    pasted_text = (request.form.get("resume_text") or "").strip()
    uploaded_file = request.files.get("resume_file")

    if not job_id and request.is_json:
        payload = request.get_json(silent=True) or {}
        job_id = (payload.get("job_id") or "").strip()
        pasted_text = (payload.get("resume_text") or "").strip()

    job = store.get_item(JOBS_TABLE_NAME, job_id) if job_id else None
    if not job:
        jobs = ensure_default_jobs()
        job = jobs[0]

    filename = "pasted_resume.txt"
    resume_text = pasted_text
    if uploaded_file and uploaded_file.filename:
        filename = uploaded_file.filename
        try:
            resume_text = extract_text_from_upload(uploaded_file)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Unable to parse file: {exc}"}), 400

    if not resume_text or len(resume_text.strip()) < 25:
        return jsonify({"error": "Please upload a readable resume file (.txt, .pdf, .docx) or paste resume text (min 25 chars)."}), 400

    analysis = analyze_and_score_resume(resume_text, filename, job)
    now_iso = datetime.now(timezone.utc).isoformat()
    candidate_id = f"cand-{uuid.uuid4().hex[:10]}"
    recruiter_email = request.current_user["sub"]  # type: ignore[attr-defined]

    candidate_item = {
        "candidate_id": candidate_id,
        "job_id": job["job_id"],
        "job_title": job["title"],
        "filename": filename,
        "status": "Shortlisted" if analysis["score"] >= 80 else "New",
        "uploaded_by": recruiter_email,
        "uploaded_at": now_iso,
        **analysis,
    }
    store.put_item(CANDIDATES_TABLE_NAME, candidate_item)

    sns_result = {"sent": False, "mode": "skipped", "detail": "Score below auto-alert threshold (75%)."}
    if analysis["score"] >= 75:
        sns_result = publish_sns_notification(
            subject=f"Top Candidate Match ({analysis['score']}%): {analysis['candidate_name']}",
            message=(
                f"AI Resume Ranking Alert\n"
                f"Candidate: {analysis['candidate_name']} ({analysis['candidate_email']})\n"
                f"Role: {job['title']}\n"
                f"AI Match Score: {analysis['score']}% ({analysis['rank_tier']})\n"
                f"Matched Skills: {', '.join(analysis['matched_skills'])}\n"
                f"Uploaded by: {recruiter_email}"
            ),
        )

    history_item = {
        "upload_id": f"upl-{uuid.uuid4().hex[:10]}",
        "candidate_id": candidate_id,
        "candidate_name": analysis["candidate_name"],
        "filename": filename,
        "job_id": job["job_id"],
        "job_title": job["title"],
        "score": analysis["score"],
        "rank_tier": analysis["rank_tier"],
        "uploaded_by": recruiter_email,
        "sns_notified": bool(sns_result.get("sent")),
        "timestamp": now_iso,
    }
    store.put_item(HISTORY_TABLE_NAME, history_item)

    return jsonify({
        "message": "Resume parsed, ranked, and stored successfully.",
        "candidate": candidate_item,
        "sns": sns_result,
        "storage_mode": store.last_mode,
    }), 201


@app.route("/api/resumes/seed-demo", methods=["POST"])
@login_required
def api_seed_demo():
    """Populate sample jobs and resumes so recruiters can immediately explore ranking & filtering."""
    ensure_default_jobs()
    existing = store.scan_all(CANDIDATES_TABLE_NAME)
    existing_names = {c.get("candidate_name") for c in existing}
    recruiter_email = request.current_user["sub"]  # type: ignore[attr-defined]
    created = []

    for sample in SAMPLE_RESUMES:
        job = store.get_item(JOBS_TABLE_NAME, sample["job_id"]) or DEFAULT_JOBS[0]
        analysis = analyze_and_score_resume(sample["text"], sample["filename"], job)
        if analysis["candidate_name"] in existing_names:
            continue

        now_iso = datetime.now(timezone.utc).isoformat()
        candidate_id = f"cand-{uuid.uuid4().hex[:10]}"
        item = {
            "candidate_id": candidate_id,
            "job_id": job["job_id"],
            "job_title": job["title"],
            "filename": sample["filename"],
            "status": "Shortlisted" if analysis["score"] >= 80 else "New",
            "uploaded_by": recruiter_email,
            "uploaded_at": now_iso,
            **analysis,
        }
        store.put_item(CANDIDATES_TABLE_NAME, item)
        store.put_item(HISTORY_TABLE_NAME, {
            "upload_id": f"upl-{uuid.uuid4().hex[:10]}",
            "candidate_id": candidate_id,
            "candidate_name": item["candidate_name"],
            "filename": sample["filename"],
            "job_id": job["job_id"],
            "job_title": job["title"],
            "score": item["score"],
            "rank_tier": item["rank_tier"],
            "uploaded_by": recruiter_email,
            "sns_notified": False,
            "timestamp": now_iso,
        })
        created.append(item)

    return jsonify({
        "message": f"Added {len(created)} sample candidate profiles.",
        "added_count": len(created),
    }), 200


@app.route("/api/candidates", methods=["GET"])
@login_required
def api_list_candidates():
    """Filter, rank, and return candidates from DynamoDB."""
    ensure_default_jobs()
    candidates = store.scan_all(CANDIDATES_TABLE_NAME)

    job_id = (request.args.get("job_id") or "").strip()
    status = (request.args.get("status") or "").strip()
    tier = (request.args.get("tier") or "").strip()
    skill = (request.args.get("skill") or "").strip().lower()
    search = (request.args.get("search") or "").strip().lower()
    min_score = float(request.args.get("min_score") or 0)
    min_exp = float(request.args.get("min_exp") or 0)

    filtered = []
    for cand in candidates:
        if job_id and cand.get("job_id") != job_id:
            continue
        if status and cand.get("status", "").lower() != status.lower():
            continue
        if tier and cand.get("rank_tier", "").lower() != tier.lower():
            continue
        if float(cand.get("score", 0)) < min_score:
            continue
        if float(cand.get("experience_years", 0)) < min_exp:
            continue
        if skill:
            cand_skills = [s.lower() for s in cand.get("extracted_skills", [])]
            if not any(skill in s for s in cand_skills):
                continue
        if search:
            haystack = " ".join([
                cand.get("candidate_name", ""),
                cand.get("candidate_email", ""),
                cand.get("job_title", ""),
                cand.get("ai_summary", ""),
                " ".join(cand.get("extracted_skills", [])),
            ]).lower()
            if search not in haystack:
                continue
        filtered.append(cand)

    filtered.sort(key=lambda c: float(c.get("score", 0)), reverse=True)
    for idx, cand in enumerate(filtered, start=1):
        cand["rank_position"] = idx

    avg_score = round(sum(float(c.get("score", 0)) for c in filtered) / len(filtered), 1) if filtered else 0
    shortlisted = sum(1 for c in filtered if c.get("status") == "Shortlisted")
    top_matches = sum(1 for c in filtered if float(c.get("score", 0)) >= 80)

    return jsonify({
        "candidates": filtered,
        "stats": {
            "total": len(filtered),
            "avg_score": avg_score,
            "shortlisted": shortlisted,
            "top_matches": top_matches,
        },
        "storage_mode": store.last_mode,
    }), 200


@app.route("/api/candidates/<candidate_id>", methods=["GET"])
@login_required
def api_get_candidate(candidate_id: str):
    cand = store.get_item(CANDIDATES_TABLE_NAME, candidate_id)
    if not cand:
        return jsonify({"error": "Candidate not found."}), 404
    return jsonify({"candidate": cand}), 200


@app.route("/api/candidates/<candidate_id>/status", methods=["PATCH"])
@login_required
def api_update_candidate_status(candidate_id: str):
    data = request.get_json(silent=True) or {}
    new_status = (data.get("status") or "").strip()
    notify_sns = bool(data.get("notify_sns", False))

    allowed = {"New", "Shortlisted", "Interview", "Rejected"}
    if new_status not in allowed:
        return jsonify({"error": f"Invalid status. Choose from: {', '.join(sorted(allowed))}"}), 400

    updated = store.update_fields(CANDIDATES_TABLE_NAME, candidate_id, {
        "status": new_status,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    })
    if not updated:
        return jsonify({"error": "Candidate not found."}), 404

    sns_result = None
    if notify_sns or new_status in ("Shortlisted", "Interview"):
        sns_result = publish_sns_notification(
            subject=f"Candidate {new_status}: {updated.get('candidate_name', 'Candidate')}",
            message=(
                f"Candidate status updated to '{new_status}'.\n"
                f"Name: {updated.get('candidate_name')}\n"
                f"Role: {updated.get('job_title')}\n"
                f"Match Score: {updated.get('score')}%\n"
                f"Updated by: {request.current_user['sub']}"  # type: ignore[attr-defined]
            ),
        )

    return jsonify({"candidate": updated, "sns": sns_result}), 200


@app.route("/api/candidates/<candidate_id>", methods=["DELETE"])
@login_required
def api_delete_candidate(candidate_id: str):
    deleted = store.delete_item(CANDIDATES_TABLE_NAME, candidate_id)
    if not deleted:
        return jsonify({"error": "Candidate not found."}), 404
    return jsonify({"message": "Candidate removed."}), 200


@app.route("/api/history", methods=["GET"])
@login_required
def api_upload_history():
    history = store.scan_all(HISTORY_TABLE_NAME)
    history.sort(key=lambda h: h.get("timestamp", ""), reverse=True)
    return jsonify({"history": history[:50]}), 200


# ---------------------------------------------------------------------------
# Amazon SNS Recruiter Notification Endpoints
# ---------------------------------------------------------------------------
@app.route("/api/sns/notify", methods=["POST"])
@login_required
def api_sns_notify():
    data = request.get_json(silent=True) or {}
    subject = (data.get("subject") or "AI Resume Ranker Alert").strip()
    message = (data.get("message") or "").strip()
    if not message:
        return jsonify({"error": "Notification message cannot be empty."}), 400

    result = publish_sns_notification(subject, message)
    return jsonify(result), 200


@app.route("/api/sns/subscribe", methods=["POST"])
@login_required
def api_sns_subscribe():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip()
    if not email or "@" not in email:
        return jsonify({"error": "Please enter a valid email address."}), 400

    if LOCAL_DEMO_MODE or sns_client is None or not SNS_TOPIC_ARN:
        return jsonify({
            "subscribed": False,
            "detail": "Configure AWS credentials and SNS_TOPIC_ARN in .env to subscribe email endpoints to Amazon SNS.",
        }), 200

    try:
        resp = sns_client.subscribe(
            TopicArn=SNS_TOPIC_ARN,
            Protocol="email",
            Endpoint=email,
        )
        return jsonify({
            "subscribed": True,
            "subscription_arn": resp.get("SubscriptionArn", "pending confirmation"),
            "detail": f"Confirmation email sent to {email}. Check your inbox to confirm the SNS subscription.",
        }), 200
    except (NoCredentialsError, ClientError, BotoCoreError) as exc:
        return jsonify({"subscribed": False, "detail": str(exc)}), 400


# ---------------------------------------------------------------------------
# Interactive AI Recruiter Chatbot Endpoint
# ---------------------------------------------------------------------------
@app.route("/api/chatbot", methods=["POST"])
@login_required
def api_chatbot():
    """Answer natural-language recruiter queries using live DynamoDB candidate data."""
    data = request.get_json(silent=True) or {}
    prompt = (data.get("message") or "").strip()
    if not prompt:
        return jsonify({"error": "Please enter a question for the AI assistant."}), 400

    lower = prompt.lower()
    candidates = store.scan_all(CANDIDATES_TABLE_NAME)
    candidates.sort(key=lambda c: float(c.get("score", 0)), reverse=True)

    # Architecture / AWS explanation intent
    if any(k in lower for k in ("aws", "architecture", "dynamodb", "sns", "iam", "ec2")):
        reply = (
            "This platform uses Python Flask + Boto3 deployed on Amazon EC2 with an AWS IAM Instance Profile. "
            f"Candidate profiles, jobs, users, and upload history live in 4 Amazon DynamoDB tables ({', '.join(TABLE_KEY_MAP)}), "
            "and Amazon SNS dispatches instant recruiter alerts when high-scoring candidates are shortlisted or uploaded."
        )
        return jsonify({"reply": reply, "highlights": []}), 200

    if not candidates:
        return jsonify({
            "reply": "No resumes have been uploaded yet. Upload a resume or click 'Load Sample Data' so I can rank and compare candidates for you!",
            "highlights": [],
        }), 200

    # Compare top 2 candidates
    if "compare" in lower and len(candidates) >= 2:
        c1, c2 = candidates[0], candidates[1]
        reply = (
            f"Comparing Top 2 Candidates:\n"
            f"1) {c1['candidate_name']} — {c1['score']}% ({c1['rank_tier']}), {c1['experience_years']} yrs exp, "
            f"Matched: {', '.join(c1.get('matched_skills', [])[:5])}.\n"
            f"2) {c2['candidate_name']} — {c2['score']}% ({c2['rank_tier']}), {c2['experience_years']} yrs exp, "
            f"Matched: {', '.join(c2.get('matched_skills', [])[:5])}."
        )
        return jsonify({"reply": reply, "highlights": [c1, c2]}), 200

    # Shortlisted candidates
    if "shortlist" in lower or "interview" in lower:
        sl = [c for c in candidates if c.get("status") in ("Shortlisted", "Interview")]
        if not sl:
            return jsonify({"reply": "No candidates are currently marked Shortlisted or Interview.", "highlights": []}), 200
        names = ", ".join(f"{c['candidate_name']} ({c['score']}%)" for c in sl[:5])
        return jsonify({
            "reply": f"There are {len(sl)} shortlisted/interview candidates: {names}.",
            "highlights": sl[:5],
        }), 200

    # Experience threshold query (e.g., "more than 3 years")
    exp_match = re.search(r"(\d+(?:\.\d+)?)\s*\+?\s*(?:years?|yrs?)", lower)
    if exp_match:
        min_y = float(exp_match.group(1))
        matched = [c for c in candidates if float(c.get("experience_years", 0)) >= min_y]
        if not matched:
            return jsonify({"reply": f"No candidates found with at least {min_y} years of experience.", "highlights": []}), 200
        summary = ", ".join(f"{c['candidate_name']} ({c['experience_years']} yrs, {c['score']}%)" for c in matched[:5])
        return jsonify({
            "reply": f"Found {len(matched)} candidate(s) with >= {min_y} years experience: {summary}.",
            "highlights": matched[:5],
        }), 200

    # Skill-based query against catalog
    queried_skills = extract_skills(prompt)
    if queried_skills:
        q_lower = {s.lower() for s in queried_skills}
        matched = [
            c for c in candidates
            if q_lower.issubset({s.lower() for s in c.get("extracted_skills", [])})
        ]
        if not matched:
            # Relax to any matching skill
            matched = [
                c for c in candidates
                if q_lower.intersection({s.lower() for s in c.get("extracted_skills", [])})
            ]
        if matched:
            summary = ", ".join(f"{c['candidate_name']} ({c['score']}%)" for c in matched[:5])
            return jsonify({
                "reply": f"Candidates matching {', '.join(queried_skills)}: {summary}.",
                "highlights": matched[:5],
            }), 200
        return jsonify({
            "reply": f"None of the current candidates list {', '.join(queried_skills)}.",
            "highlights": [],
        }), 200

    # Default: top ranked summary
    top_n = candidates[:3]
    summary_lines = [
        f"#{i + 1} {c['candidate_name']} — {c['score']}% ({c['job_title']}, {c['experience_years']} yrs)"
        for i, c in enumerate(top_n)
    ]
    return jsonify({
        "reply": f"Out of {len(candidates)} total candidates, here are the top ranked:\n" + "\n".join(summary_lines),
        "highlights": top_n,
    }), 200


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug_mode = os.getenv("FLASK_ENV", "development") == "development"
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
