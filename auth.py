"""
InterviewCrest — Authentication, Email OTP & OAuth Module
==========================================================
- bcrypt password hashing (direct, no passlib)
- PyJWT session tokens stored in HttpOnly cookies
- 6-digit Email OTP with SMTP or console fallback
- Google & Facebook OAuth 2.0 readiness
"""

import os
import re
import secrets
import hashlib
import smtplib
import logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timezone, timedelta
from urllib.parse import urlencode

import bcrypt
import jwt
import httpx
from dotenv import load_dotenv
from fastapi import Request, Response

from database import SessionLocal, User, OTPCode, PendingInterview, InterviewRecord

load_dotenv()
logger = logging.getLogger("interviewcrest.auth")

# ---------------------------------------------------------------------------
# Config from .env
# ---------------------------------------------------------------------------
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "")
if not JWT_SECRET_KEY:
    JWT_SECRET_KEY = "ic-dev-local-only-NOT-FOR-PRODUCTION-" + secrets.token_hex(16)
    logger.warning("[InterviewCrest] JWT_SECRET_KEY not set in .env — using generated dev key (NOT safe for production)")

JWT_ALGORITHM = "HS256"
JWT_EXPIRY_DAYS = 7
COOKIE_NAME = "ic_session"

SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_EMAIL = os.getenv("SMTP_EMAIL", "")
SMTP_APP_PASSWORD = os.getenv("SMTP_APP_PASSWORD", "")

GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")
FACEBOOK_APP_ID = os.getenv("FACEBOOK_APP_ID", "")
FACEBOOK_APP_SECRET = os.getenv("FACEBOOK_APP_SECRET", "")

APP_BASE_URL = os.getenv("APP_BASE_URL", "http://127.0.0.1:8000").rstrip("/")


# ---------------------------------------------------------------------------
# Password Hashing (bcrypt direct)
# ---------------------------------------------------------------------------
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


# ---------------------------------------------------------------------------
# JWT Token Management
# ---------------------------------------------------------------------------
def create_jwt(user_id: int, email: str) -> str:
    payload = {
        "user_id": user_id,
        "email": email,
        "exp": datetime.now(timezone.utc) + timedelta(days=JWT_EXPIRY_DAYS),
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def decode_jwt(token: str) -> dict | None:
    try:
        return jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


def set_session_cookie(response: Response, token: str):
    is_prod = APP_BASE_URL.startswith("https")
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=is_prod,
        max_age=JWT_EXPIRY_DAYS * 86400,
        path="/",
    )


def clear_session_cookie(response: Response):
    response.delete_cookie(key=COOKIE_NAME, path="/")


def get_current_user_optional(request: Request, db) -> User | None:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    payload = decode_jwt(token)
    if not payload:
        return None
    user_id = payload.get("user_id")
    if not user_id:
        return None
    return db.query(User).filter(User.id == user_id).first()


# ---------------------------------------------------------------------------
# 6-Digit Email OTP
# ---------------------------------------------------------------------------
def _hash_otp(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def generate_and_send_otp(email: str, purpose: str = "verify_email") -> dict:
    code = str(secrets.randbelow(900000) + 100000)
    code_hash = _hash_otp(code)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)

    db = SessionLocal()
    try:
        otp = OTPCode(
            email=email.lower().strip(),
            code_hash=code_hash,
            purpose=purpose,
            expires_at=expires_at,
        )
        db.add(otp)
        db.commit()
    finally:
        db.close()

    if SMTP_EMAIL and SMTP_APP_PASSWORD:
        try:
            _send_otp_email(email, code)
            return {"otp_sent": True, "delivery_mode": "email"}
        except Exception as e:
            logger.error(f"[InterviewCrest] SMTP send failed: {e}")
            logger.info(f"[InterviewCrest DEV OTP] Email: {email} | Code: {code}")
            return {"otp_sent": True, "delivery_mode": "console_dev"}
    else:
        logger.info(f"[InterviewCrest DEV OTP] Email: {email} | Code: {code}")
        print(f"\n[InterviewCrest DEV OTP] Email: {email} | Code: {code}\n")
        return {"otp_sent": True, "delivery_mode": "console_dev"}


def verify_otp(email: str, code: str, purpose: str = "verify_email") -> bool:
    code_hash = _hash_otp(code)
    now = datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        otp = (
            db.query(OTPCode)
            .filter(
                OTPCode.email == email.lower().strip(),
                OTPCode.code_hash == code_hash,
                OTPCode.purpose == purpose,
                OTPCode.used == False,
                OTPCode.expires_at > now,
            )
            .order_by(OTPCode.id.desc())
            .first()
        )
        if otp:
            otp.used = True
            db.commit()
            return True
        return False
    finally:
        db.close()


def check_otp_cooldown(email: str) -> bool:
    """Return True if user must wait (sent OTP in last 60 seconds)."""
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=60)
    db = SessionLocal()
    try:
        recent = (
            db.query(OTPCode)
            .filter(OTPCode.email == email.lower().strip(), OTPCode.created_at > cutoff)
            .first()
        )
        return recent is not None
    finally:
        db.close()


def _send_otp_email(to_email: str, code: str):
    subject = f"InterviewCrest — Your Verification Code: {code}"
    html_body = f"""
    <div style="font-family: 'Segoe UI', Arial, sans-serif; max-width: 480px; margin: 0 auto; padding: 32px; background: #F8FAFC; border-radius: 16px;">
        <div style="text-align: center; margin-bottom: 24px;">
            <h1 style="color: #0F172A; font-size: 22px; margin: 0;">Interview<span style="color: #3B82F6;">Crest</span></h1>
        </div>
        <div style="background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 12px; padding: 28px; text-align: center;">
            <p style="color: #475569; font-size: 14px; margin: 0 0 20px;">Enter this code to verify your account:</p>
            <div style="background: #0F172A; color: #38BDF8; font-size: 32px; font-weight: bold; letter-spacing: 8px; padding: 16px 24px; border-radius: 10px; display: inline-block; font-family: monospace;">
                {code}
            </div>
            <p style="color: #94A3B8; font-size: 12px; margin: 20px 0 0;">This code expires in 10 minutes.</p>
        </div>
        <p style="color: #94A3B8; font-size: 11px; text-align: center; margin-top: 20px;">
            If you did not request this code, please ignore this email.<br>
            &copy; 2026 InterviewCrest.com
        </p>
    </div>
    """
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = f"InterviewCrest <{SMTP_EMAIL}>"
    msg["To"] = to_email
    msg.attach(MIMEText(f"Your InterviewCrest verification code is: {code}\n\nThis code expires in 10 minutes.", "plain"))
    msg.attach(MIMEText(html_body, "html"))

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
        server.starttls()
        server.login(SMTP_EMAIL, SMTP_APP_PASSWORD)
        server.sendmail(SMTP_EMAIL, to_email, msg.as_string())


# ---------------------------------------------------------------------------
# Email Validation
# ---------------------------------------------------------------------------
EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")


def is_valid_email(email: str) -> bool:
    return bool(EMAIL_REGEX.match(email.strip()))


# ---------------------------------------------------------------------------
# OAuth Provider Status
# ---------------------------------------------------------------------------
def get_provider_status() -> dict:
    return {
        "google_enabled": bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET),
        "facebook_enabled": bool(FACEBOOK_APP_ID and FACEBOOK_APP_SECRET),
        "smtp_enabled": bool(SMTP_EMAIL and SMTP_APP_PASSWORD),
    }


# ---------------------------------------------------------------------------
# Google OAuth 2.0
# ---------------------------------------------------------------------------
def google_login_url(claim_token: str = "") -> str | None:
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        return None
    state = claim_token or "none"
    params = {
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": f"{APP_BASE_URL}/auth/google/callback",
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "access_type": "offline",
        "prompt": "select_account",
    }
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params)


async def google_callback(code: str, state: str = "none") -> dict:
    """Exchange code for tokens, fetch profile, upsert user, return user + claim_token."""
    async with httpx.AsyncClient() as client:
        token_resp = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "code": code,
                "redirect_uri": f"{APP_BASE_URL}/auth/google/callback",
                "grant_type": "authorization_code",
            },
        )
        if token_resp.status_code != 200:
            return {"error": "Failed to exchange Google auth code"}
        tokens = token_resp.json()
        access_token = tokens.get("access_token")

        profile_resp = await client.get(
            "https://www.googleapis.com/oauth2/v2/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if profile_resp.status_code != 200:
            return {"error": "Failed to fetch Google profile"}
        profile = profile_resp.json()

    email = profile.get("email", "").lower().strip()
    name = profile.get("name", email.split("@")[0])
    oauth_sub = profile.get("id", "")

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        if user:
            if not user.oauth_sub:
                user.oauth_sub = oauth_sub
                user.auth_provider = "google"
            user.is_verified = True
            db.commit()
        else:
            user = User(
                name=name,
                email=email,
                password_hash="oauth_no_password",
                auth_provider="google",
                oauth_sub=oauth_sub,
                is_verified=True,
            )
            db.add(user)
            db.commit()
            db.refresh(user)

        claim_token = state if state != "none" else ""
        return {"user": user, "claim_token": claim_token, "user_id": user.id, "email": user.email}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Facebook OAuth 2.0
# ---------------------------------------------------------------------------
def facebook_login_url(claim_token: str = "") -> str | None:
    if not FACEBOOK_APP_ID or not FACEBOOK_APP_SECRET:
        return None
    state = claim_token or "none"
    params = {
        "client_id": FACEBOOK_APP_ID,
        "redirect_uri": f"{APP_BASE_URL}/auth/facebook/callback",
        "scope": "email,public_profile",
        "state": state,
        "response_type": "code",
    }
    return "https://www.facebook.com/v18.0/dialog/oauth?" + urlencode(params)


async def facebook_callback(code: str, state: str = "none") -> dict:
    async with httpx.AsyncClient() as client:
        token_resp = await client.get(
            "https://graph.facebook.com/v18.0/oauth/access_token",
            params={
                "client_id": FACEBOOK_APP_ID,
                "client_secret": FACEBOOK_APP_SECRET,
                "redirect_uri": f"{APP_BASE_URL}/auth/facebook/callback",
                "code": code,
            },
        )
        if token_resp.status_code != 200:
            return {"error": "Failed to exchange Facebook auth code"}
        access_token = token_resp.json().get("access_token")

        profile_resp = await client.get(
            "https://graph.facebook.com/me",
            params={"fields": "id,name,email", "access_token": access_token},
        )
        if profile_resp.status_code != 200:
            return {"error": "Failed to fetch Facebook profile"}
        profile = profile_resp.json()

    email = profile.get("email", "").lower().strip()
    if not email:
        return {"error": "Facebook did not return an email address. Please use email signup."}
    name = profile.get("name", email.split("@")[0])
    oauth_sub = profile.get("id", "")

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        if user:
            if not user.oauth_sub:
                user.oauth_sub = oauth_sub
                user.auth_provider = "facebook"
            user.is_verified = True
            db.commit()
        else:
            user = User(
                name=name,
                email=email,
                password_hash="oauth_no_password",
                auth_provider="facebook",
                oauth_sub=oauth_sub,
                is_verified=True,
            )
            db.add(user)
            db.commit()
            db.refresh(user)

        claim_token = state if state != "none" else ""
        return {"user": user, "claim_token": claim_token, "user_id": user.id, "email": user.email}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Claim Token: Move PendingInterview -> InterviewRecord
# ---------------------------------------------------------------------------
def claim_pending_interview(claim_token: str, user_id: int) -> dict | None:
    """Migrate a PendingInterview to InterviewRecord for the given user. Returns full report or None."""
    import json
    if not claim_token:
        return None
    db = SessionLocal()
    try:
        pending = db.query(PendingInterview).filter(PendingInterview.claim_token == claim_token).first()
        if not pending:
            return None

        record = InterviewRecord(
            user_id=user_id,
            job_role=pending.job_role,
            experience_level=pending.experience_level,
            score=pending.score,
            technical_score=pending.technical_score,
            communication_score=pending.communication_score,
            verdict=pending.verdict,
            summary=pending.summary,
            strengths_json=pending.strengths_json,
            improvements_json=pending.improvements_json,
            transcript_json=pending.transcript_json,
        )
        db.add(record)
        db.delete(pending)
        db.commit()

        return {
            "locked": False,
            "score": record.score,
            "technical_score": record.technical_score,
            "communication_score": record.communication_score,
            "verdict": record.verdict,
            "summary": record.summary,
            "strengths": json.loads(record.strengths_json),
            "improvements": json.loads(record.improvements_json),
            "transcript": json.loads(record.transcript_json),
        }
    finally:
        db.close()
