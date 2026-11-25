"""
InterviewCrest — SQLAlchemy Database Layer
==========================================
Connects to Neon PostgreSQL via DATABASE_URL in .env,
with automatic fallback to local SQLite if DATABASE_URL is not set.
"""

import os
from datetime import datetime, timezone

from dotenv import load_dotenv
from sqlalchemy import (
    Column, Integer, String, Text, DateTime, Boolean, ForeignKey,
    create_engine, inspect, text,
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship

load_dotenv()

# ---------------------------------------------------------------------------
# 1. Engine configuration
# ---------------------------------------------------------------------------
_raw_url = os.getenv("DATABASE_URL", "")

if _raw_url:
    if _raw_url.startswith("postgres://"):
        _raw_url = _raw_url.replace("postgres://", "postgresql://", 1)
    DATABASE_URL = _raw_url
    engine = create_engine(
        DATABASE_URL,
        pool_pre_ping=True,
        pool_recycle=300,
        connect_args={"connect_timeout": 10},
    )
    DB_TYPE = "postgresql"
else:
    DATABASE_URL = "sqlite:///./interviewcrest.db"
    engine = create_engine(
        DATABASE_URL,
        connect_args={"check_same_thread": False},
    )
    DB_TYPE = "sqlite"

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


# ---------------------------------------------------------------------------
# 2. ORM Models
# ---------------------------------------------------------------------------
def _utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    phone_number = Column(String(30), nullable=True)
    auth_provider = Column(String(30), default="email", nullable=False)
    oauth_sub = Column(String(255), nullable=True, index=True)
    is_verified = Column(Boolean, default=False, nullable=False)
    plan = Column(String(20), default="free", nullable=False)
    daily_interviews_used = Column(Integer, default=0, nullable=False)
    last_interview_date = Column(String(20), nullable=True)
    created_at = Column(DateTime, default=_utcnow)

    interviews = relationship("InterviewRecord", back_populates="user", cascade="all, delete-orphan")


class InterviewRecord(Base):
    __tablename__ = "interviews"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    job_role = Column(String(150), nullable=False)
    experience_level = Column(String(50), nullable=False)
    score = Column(Integer, default=0)
    technical_score = Column(Integer, default=0)
    communication_score = Column(Integer, default=0)
    verdict = Column(String(80), nullable=False)
    summary = Column(Text, nullable=False)
    strengths_json = Column(Text, nullable=False)
    improvements_json = Column(Text, nullable=False)
    transcript_json = Column(Text, nullable=False)
    created_at = Column(DateTime, default=_utcnow)

    user = relationship("User", back_populates="interviews")


class Article(Base):
    __tablename__ = "articles"

    id = Column(Integer, primary_key=True, autoincrement=True)
    title = Column(String(300), nullable=False)
    slug = Column(String(300), unique=True, index=True, nullable=False)
    category = Column(String(100), nullable=False)
    summary = Column(Text, nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(String(20), nullable=False)


class ProWaitlist(Base):
    __tablename__ = "pro_waitlist"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    target_field = Column(String(150), nullable=True)
    created_at = Column(DateTime, default=_utcnow)


class OTPCode(Base):
    __tablename__ = "otp_codes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), index=True, nullable=False)
    code_hash = Column(String(255), nullable=False)
    purpose = Column(String(30), default="verify_email", nullable=False)
    expires_at = Column(DateTime, nullable=False)
    used = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=_utcnow)


class PendingInterview(Base):
    __tablename__ = "pending_interviews"

    id = Column(Integer, primary_key=True, autoincrement=True)
    claim_token = Column(String(64), unique=True, index=True, nullable=False)
    job_role = Column(String(150), nullable=False)
    experience_level = Column(String(50), nullable=False)
    score = Column(Integer, default=0)
    technical_score = Column(Integer, default=0)
    communication_score = Column(Integer, default=0)
    verdict = Column(String(80), nullable=False)
    summary = Column(Text, nullable=False)
    strengths_json = Column(Text, nullable=False)
    improvements_json = Column(Text, nullable=False)
    transcript_json = Column(Text, nullable=False)
    created_at = Column(DateTime, default=_utcnow)


# ---------------------------------------------------------------------------
# 3. Helpers
# ---------------------------------------------------------------------------
def get_db():
    """Yield a SQLAlchemy session and ensure it is closed after use."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_db_session():
    """Return a plain session (for non-FastAPI / manual use)."""
    return SessionLocal()


def _migrate_users_table(conn, is_pg: bool):
    """Idempotently add new columns to the existing users table."""
    new_columns = [
        ("phone_number", "VARCHAR(30)", "NULL"),
        ("auth_provider", "VARCHAR(30)", "'email'"),
        ("oauth_sub", "VARCHAR(255)", "NULL"),
        ("is_verified", "BOOLEAN", "FALSE"),
    ]

    if is_pg:
        for col_name, col_type, default in new_columns:
            default_clause = f"DEFAULT {default}" if default != "NULL" else ""
            sql = f"ALTER TABLE users ADD COLUMN IF NOT EXISTS {col_name} {col_type} {default_clause}"
            conn.execute(text(sql))
    else:
        # SQLite: check existing columns via PRAGMA
        result = conn.execute(text("PRAGMA table_info(users)"))
        existing_cols = {row[1] for row in result.fetchall()}
        for col_name, col_type, default in new_columns:
            if col_name not in existing_cols:
                default_clause = f"DEFAULT {default}" if default != "NULL" else ""
                sql = f"ALTER TABLE users ADD COLUMN {col_name} {col_type} {default_clause}"
                conn.execute(text(sql))
    conn.commit()


def init_db():
    """Create all tables, run safe migrations, and seed starter articles."""
    Base.metadata.create_all(bind=engine)

    # Run safe migration for users table new columns
    with engine.connect() as conn:
        _migrate_users_table(conn, DB_TYPE == "postgresql")

    db = SessionLocal()
    try:
        count = db.query(Article).count()
        if count == 0:
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            starter_articles = [
                Article(
                    title="How to Give Clear, Structured Answers in Any Job Interview",
                    slug="how-to-give-clear-structured-answers-in-any-interview",
                    category="Interview Strategy",
                    summary="A concise 3-part method to answer role-specific and behavioral questions clearly across IT, business, healthcare, and engineering interviews.",
                    content=(
                        "Qualified candidates often lose offers not because they lack competence, but because their answers wander without reaching a clear point.\n\n"
                        "## 1. Lead With the Direct Answer\nBegin with one plain sentence that directly answers what the interviewer asked. Save extra background details unless they ask for more context.\n\n"
                        "## 2. Back It Up With One Concrete Example\nSupport your point with a real outcome—a patient case managed under pressure, a campaign metric improved, a financial audit resolved, or a system defect fixed.\n\n"
                        "## 3. Leave Space for Follow-Up Questions\nStrong interviews work like real professional conversations. Aim for a focused 30 to 45 second answer, then pause so the interviewer can probe deeper.\n\n"
                        "## Quick Checklist Before You Speak\n- Answer the exact question asked in your first sentence\n- Include one measurable fact, metric, or specific decision\n- Stop cleanly instead of repeating your point twice"
                    ),
                    created_at=today,
                ),
                Article(
                    title="5 Common Mistakes That Quietly Lower Your Interview Score",
                    slug="common-mistakes-that-lower-your-interview-score",
                    category="Career Guide",
                    summary="From guessing blindly to using vague claims, learn the five habits hiring managers immediately penalize across industries.",
                    content=(
                        "Whether you are interviewing for a clinical, corporate, engineering, or software position, interviewers look for precision and honest judgment.\n\n"
                        "## 1. Bluffing When Unsure\nMaking up facts destroys trust fast. State clearly what you know and walk through how you would verify the missing piece.\n\n"
                        "## 2. Relying on Vague Claims\nStatements like 'I improved team efficiency' carry little weight without specifying what problem existed, what action you took, and what changed.\n\n"
                        "## 3. Ignoring Trade-Offs and Risks\nEvery serious role involves constraints—budget, time, safety, or accuracy. Explaining how you weighed trade-offs signals real-world readiness.\n\n"
                        "## 4. Preparing Only by Reading\nReading sample answers silently feels effortless, but speaking them aloud immediately reveals hesitation and missing details."
                    ),
                    created_at=today,
                ),
                Article(
                    title="How to Handle Tough Follow-Up Questions Under Pressure",
                    slug="how-to-handle-tough-follow-up-questions",
                    category="Mock Practice",
                    summary="Real hiring panels rarely stop at your first response. Here is how to prepare for the second and third probing questions that decide the offer.",
                    content=(
                        "Memorized scripts break down the moment an interviewer asks 'Why did you choose that approach?' or 'What would you do if that failed?'\n\n"
                        "## Know the Reasoning Behind Your Experience\nFor every key skill or project on your resume, be ready to explain why a decision was made, what alternatives existed, and what could go wrong.\n\n"
                        "## Train One Question at a Time\nPracticing short, back-and-forth sessions trains your mind to stay calm, concise, and accurate when follow-up questions arrive unexpectedly.\n\n"
                        "## Focus on Exact Gaps After Practice\nAfter each mock session, fix the specific factual or structural gap pointed out in your evaluation before moving to the next round."
                    ),
                    created_at=today,
                ),
            ]
            db.add_all(starter_articles)
            db.commit()
    finally:
        db.close()
