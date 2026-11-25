from fastapi import FastAPI, Header, HTTPException, Request, Response as FastAPIResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, Response, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional
import os
import re
import json
import uuid
import time
import html
import math
import secrets
import requests
import csv
import io
import asyncio
from datetime import datetime, timezone
from dotenv import load_dotenv
from sqlalchemy import text as sa_text, inspect as sa_inspect, func, or_ as sa_or

from database import (
    engine, DB_TYPE, SessionLocal, Article, User,
    InterviewRecord, ProWaitlist, PendingInterview, OTPCode,
    init_db as db_init_db, get_db_session,
)
from auth import (
    hash_password, verify_password, create_jwt, set_session_cookie,
    clear_session_cookie, get_current_user_optional, generate_and_send_otp,
    verify_otp, check_otp_cooldown, is_valid_email, get_provider_status,
    google_login_url, google_callback, facebook_login_url, facebook_callback,
    claim_pending_interview, COOKIE_NAME, APP_BASE_URL,
)

# 1. .env سے سیٹنگز لوڈ کرنا
load_dotenv()
CF_ACCOUNT_ID = os.getenv("CLOUDFLARE_ACCOUNT_ID")
CF_API_TOKEN = os.getenv("CLOUDFLARE_API_TOKEN")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123")

CONTACT_EMAIL = "shahfaisalkhan090909@gmail.com"
WHATSAPP_DISPLAY = "+92 327 9069438"
WHATSAPP_LINK = "https://wa.me/923279069438"

# بلٹ اِن SVG فیویکون
FAVICON_RAW_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect width="64" height="64" rx="14" fill="#0F172A"/>
  <path d="M32 6L35 13L42 16L35 19L32 26L29 19L22 16L29 13Z" fill="#38BDF8"/>
  <path d="M13 24L32 18L51 24V38C51 47 42.5 53.5 32 57C21.5 53.5 13 47 13 38V24Z" fill="none" stroke="#3B82F6" stroke-width="4" stroke-linejoin="round"/>
  <path d="M20 40L27 31L33 37L39 30L44 39" fill="none" stroke="#38BDF8" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""

FAVICON_DATA_URI = (
    "data:image/svg+xml,"
    "%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E"
    "%3Crect width='64' height='64' rx='14' fill='%230F172A'/%3E"
    "%3Cpath d='M32 6L35 13L42 16L35 19L32 26L29 19L22 16L29 13Z' fill='%2338BDF8'/%3E"
    "%3Cpath d='M13 24L32 18L51 24V38C51 47 42.5 53.5 32 57C21.5 53.5 13 47 13 38V24Z' fill='none' stroke='%233B82F6' stroke-width='4' stroke-linejoin='round'/%3E"
    "%3Cpath d='M20 40L27 31L33 37L39 30L44 39' fill='none' stroke='%2338BDF8' stroke-width='3.5' stroke-linecap='round' stroke-linejoin='round'/%3E"
    "%3C/svg%3E"
)

app = FastAPI(title="InterviewCrest")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

os.makedirs("static", exist_ok=True)
app.mount("/static", StaticFiles(directory="static"), name="static")

interview_sessions = {}
SESSION_TTL_SECONDS = 7200


# ===================== Database initialisation =====================
def slugify(text: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9\s-]", "", text.lower()).strip()
    slug = re.sub(r"[\s_-]+", "-", slug)
    return slug or f"article-{int(time.time())}"


def estimate_read_minutes(content: str) -> int:
    words = len(content.split())
    return max(2, math.ceil(words / 180))


db_init_db()


# ===================== Pydantic ماڈلز =====================
class StartRequest(BaseModel):
    job_role: str
    experience_level: str = "Mid-Level"
    interview_style: Optional[str] = "Balanced Mix (General + Role-Specific)"
    focus_details: Optional[str] = ""
    article_slug: Optional[str] = None
    language: str = "en"


class ChatRequest(BaseModel):
    session_id: str
    user_message: str


class EndRequest(BaseModel):
    session_id: str

class TTSRequest(BaseModel):
    text: str
    language: str = "ur"


class ArticlePayload(BaseModel):
    title: str
    category: str = "Interview Guide"
    summary: str
    content: str


class AdminLoginRequest(BaseModel):
    password: str


class RegisterRequest(BaseModel):
    name: str
    email: str
    password: str
    phone_number: Optional[str] = None


class VerifyOTPRequest(BaseModel):
    email: str
    code: str
    purpose: str = "verify_email"
    claim_token: Optional[str] = None


class LoginRequest(BaseModel):
    email: str
    password: str
    claim_token: Optional[str] = None


class LoginOTPRequest(BaseModel):
    email: str


class LoginOTPVerifyRequest(BaseModel):
    email: str
    code: str
    claim_token: Optional[str] = None


class ResendOTPRequest(BaseModel):
    email: str
    purpose: str = "verify_email"


class ClaimRequest(BaseModel):
    claim_token: str


class ProfileUpdateRequest(BaseModel):
    name: str
    phone_number: Optional[str] = None


class ProWaitlistRequest(BaseModel):
    email: str
    target_field: Optional[str] = ""


class UserPlanUpdateRequest(BaseModel):
    plan: str


def require_current_user(request: Request, db) -> User:
    user = get_current_user_optional(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


def verify_admin(x_admin_password: str = Header(default="")):
    if x_admin_password != ADMIN_PASSWORD:
        raise HTTPException(status_code=401, detail="Invalid admin password")


def cleanup_old_sessions():
    now = time.time()
    expired = [
        sid for sid, data in interview_sessions.items()
        if now - data.get("updated_at", now) > SESSION_TTL_SECONDS
    ]
    for sid in expired:
        interview_sessions.pop(sid, None)


def extract_text(result_data):
    res = result_data.get("result", {})
    if isinstance(res, dict):
        if res.get("response"):
            return str(res["response"]).strip()
        choices = res.get("choices")
        if choices and len(choices) > 0:
            content = choices[0].get("message", {}).get("content")
            if content:
                return str(content).strip()
    return None


def call_cloudflare_ai(messages, max_tokens=110, temperature=0.5, language: str = "en"):
    if not CF_ACCOUNT_ID or not CF_API_TOKEN:
        return None, None, ".env فائل میں Cloudflare کی Account ID یا API Token موجود نہیں ہے۔"

    if language == "ur":
        models_to_try = [
            "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
            "@cf/meta/llama-3.1-8b-instruct-fp8-fast",
            "@cf/meta/llama-3.1-8b-instruct-fast",
        ]
    else:
        models_to_try = [
            "@cf/meta/llama-3.1-8b-instruct-fp8-fast",
            "@cf/meta/llama-3.1-8b-instruct-fast",
            "@cf/meta/llama-4-scout-17b-16e-instruct",
            "@cf/moonshotai/kimi-k2.7-code",
        ]

    headers = {
        "Authorization": f"Bearer {CF_API_TOKEN}",
        "Content-Type": "application/json",
    }

    payload = {
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": temperature,
    }

    last_error = None
    for model_name in models_to_try:
        url = f"https://api.cloudflare.com/client/v4/accounts/{CF_ACCOUNT_ID}/ai/run/{model_name}"
        try:
            response = requests.post(url, headers=headers, json=payload, timeout=25)
            result = response.json()
            if response.status_code == 200 and result.get("success"):
                answer = extract_text(result)
                if answer:
                    return answer, model_name, None
            else:
                last_error = result.get("errors", result)
        except Exception as e:
            last_error = str(e)

    return None, None, f"AI سے رابطہ نہیں ہو سکا: {last_error}"


def render_articles_html_cards():
    """ہوم پیج کے لیے پریمیم ایڈیٹوریل کارڈز (سرور سائیڈ رینڈرڈ برائے ٹاپ SEO)"""
    db = get_db_session()
    try:
        rows = db.query(Article).order_by(Article.id.desc()).limit(12).all()
    finally:
        db.close()

    if not rows:
        return '<p class="text-slateink text-sm col-span-full text-center">No articles published yet.</p>'

    cards = []
    for idx, r in enumerate(rows):
        title_esc = html.escape(r.title)
        cat_esc = html.escape(r.category)
        sum_esc = html.escape(r.summary)
        slug_esc = html.escape(r.slug)
        date_esc = html.escape(r.created_at)
        mins = estimate_read_minutes(r.content)

        cards.append(f"""
        <article class="group bg-white border border-slate-200/90 hover:border-slate-300 rounded-2xl p-6 sm:p-7 transition-all duration-200 shadow-sm hover:shadow-md flex flex-col justify-between">
            <div>
                <div class="flex items-center justify-between gap-2 mb-3.5">
                    <span class="text-xs font-semibold text-crest uppercase tracking-wider font-mono text-[11px]">{cat_esc}</span>
                    <span class="text-xs text-slate-400 font-mono">{mins} min read</span>
                </div>
                <h3 class="font-heading font-bold text-navy text-lg sm:text-xl leading-snug mb-3 group-hover:text-crest transition">
                    <a href="/article/{slug_esc}" class="save-scroll-link">{title_esc}</a>
                </h3>
                <p class="text-sm text-slateink leading-relaxed">{sum_esc}</p>
            </div>
            <div class="pt-5 mt-5 border-t border-slate-100 flex items-center justify-between">
                <span class="text-xs text-slate-400 font-mono">{date_esc}</span>
                <a href="/article/{slug_esc}" class="save-scroll-link inline-flex items-center gap-1 text-sm font-semibold text-crest group-hover:translate-x-0.5 transition-transform">
                    <span>Read article</span>
                    <span>→</span>
                </a>
            </div>
        </article>
        """)
    return "\n".join(cards)


def format_article_body(raw_text: str) -> str:
    """ہیڈنگز، پیراگراف اور بلٹ پوائنٹس کو صاف HTML میں بدلنا"""
    blocks = [b.strip() for b in raw_text.split("\n\n") if b.strip()]
    parts = []
    for block in blocks:
        lines = [ln.strip() for ln in block.split("\n") if ln.strip()]
        if block.startswith("## "):
            heading = html.escape(block[3:].strip())
            parts.append(f'<h2 class="font-heading text-2xl font-bold text-navy mt-8 mb-3 pb-2 border-b border-slate-100">{heading}</h2>')
        elif block.startswith("### "):
            heading = html.escape(block[4:].strip())
            parts.append(f'<h3 class="font-heading text-xl font-bold text-navy mt-6 mb-2">{heading}</h3>')
        elif all(ln.startswith("- ") or ln.startswith("* ") for ln in lines):
            items_html = "".join(
                f'<li class="flex items-start gap-2.5"><span class="text-crest font-bold mt-1">•</span><span>{html.escape(ln[2:].strip())}</span></li>'
                for ln in lines
            )
            parts.append(f'<ul class="space-y-2.5 my-5 bg-glass border border-slate-200 rounded-xl p-5 text-slateink text-sm sm:text-base">{items_html}</ul>')
        else:
            escaped = html.escape(block).replace("\n", "<br>")
            parts.append(f'<p class="text-slateink text-base leading-8 mb-4">{escaped}</p>')
    return "\n".join(parts)


def render_info_page(page_title: str, meta_desc: str, canonical_path: str, badge: str, h1: str, lead: str, content_html: str) -> HTMLResponse:
    return HTMLResponse(f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{html.escape(page_title)} — InterviewCrest</title>
    <meta name="description" content="{html.escape(meta_desc)}">
    <link rel="canonical" href="https://interviewcrest.com{canonical_path}">
    <link rel="icon" type="image/svg+xml" href="{FAVICON_DATA_URI}">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@500;600&family=Plus+Jakarta+Sans:wght@700;800&display=swap" rel="stylesheet">
    <script src="https://cdn.tailwindcss.com"></script>
    <script>
        tailwind.config = {{
            theme: {{
                extend: {{
                    fontFamily: {{ heading: ['"Plus Jakarta Sans"', 'sans-serif'], sans: ['Inter', 'sans-serif'], mono: ['"JetBrains Mono"', 'monospace'] }},
                    colors: {{ navy: '#0F172A', crest: '#3B82F6', glass: '#F8FAFC', spark: '#38BDF8', slateink: '#475569' }}
                }}
            }}
        }}
    </script>
</head>
<body class="bg-glass text-navy font-sans antialiased min-h-screen flex flex-col">
    <header class="bg-navy text-white border-b border-slate-800 sticky top-0 z-50 min-h-[76px] sm:min-h-[88px] flex items-center">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 w-full py-2 flex items-center justify-between">
            <a href="/" onclick="sessionStorage.removeItem('ic_return_scroll')" class="flex items-center gap-2.5 py-1">
                <img src="/static/logo.png" alt="InterviewCrest" class="h-14 sm:h-16 lg:h-20 w-auto object-contain"
                     onerror="this.style.display='none'; document.getElementById('fbLogo').classList.remove('hidden');">
                <span id="fbLogo" class="hidden font-heading text-2xl font-extrabold">Interview<span class="text-crest">Crest</span></span>
            </a>
            <div class="flex items-center gap-6 text-sm text-slate-300">
                <a href="/?restore=1" class="hover:text-white transition hidden sm:inline">← Return to Page</a>
                <a href="/about" class="hover:text-white transition hidden sm:inline">About</a>
                <a href="/contact" class="hover:text-white transition hidden sm:inline">Contact</a>
                <a href="/?start=1" class="bg-crest hover:bg-blue-600 text-white font-semibold px-4 py-2.5 rounded-lg transition">Start Session</a>
            </div>
        </div>
    </header>

    <main class="flex-1 max-w-4xl w-full mx-auto px-4 sm:px-6 py-12 sm:py-16">
        <a href="/?restore=1" class="inline-flex items-center gap-1.5 text-sm font-semibold text-crest hover:text-blue-700 bg-blue-50 hover:bg-blue-100 border border-blue-200 px-4 py-2 rounded-lg transition">
            <span>← Back to InterviewCrest</span>
        </a>
        <div class="mt-6">
            <span class="font-mono text-xs font-semibold text-crest bg-blue-50 border border-blue-200 px-2.5 py-1 rounded-md uppercase">{html.escape(badge)}</span>
            <h1 class="font-heading text-3xl sm:text-4xl font-extrabold text-navy mt-3 mb-3">{html.escape(h1)}</h1>
            <p class="text-slateink text-base sm:text-lg leading-relaxed mb-8">{html.escape(lead)}</p>
        </div>
        <div class="bg-white border border-slate-200 rounded-2xl p-6 sm:p-10 shadow-sm space-y-6 text-slateink text-sm sm:text-base leading-7">
            {content_html}
        </div>
    </main>

    <footer class="bg-navy text-slate-400 border-t border-slate-800 py-8 mt-12">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs">
            <p>© 2026 InterviewCrest.com • All rights reserved.</p>
            <div class="flex flex-wrap gap-5">
                <a href="/about" class="hover:text-white transition">About Us</a>
                <a href="/privacy-policy" class="hover:text-white transition">Privacy Policy</a>
                <a href="/terms" class="hover:text-white transition">Terms of Service</a>
                <a href="/contact" class="hover:text-white transition">Contact</a>
            </div>
        </div>
    </footer>
</body>
</html>""")


# ===================== Favicon، ہوم پیج، قانونی پیجز، ایڈمن اور SEO روٹس =====================
@app.get("/favicon.ico")
def serve_favicon():
    if os.path.exists("static/favicon.png"):
        return FileResponse("static/favicon.png")
    return Response(content=FAVICON_RAW_SVG, media_type="image/svg+xml")


@app.get("/", response_class=HTMLResponse)
def serve_home():
    if not os.path.exists("index.html"):
        return HTMLResponse("<h1>index.html not found</h1>", status_code=404)
    with open("index.html", "r", encoding="utf-8") as f:
        page_html = f.read()
    page_html = page_html.replace("<!-- SSR_ARTICLES -->", render_articles_html_cards())
    return HTMLResponse(content=page_html)


@app.get("/about", response_class=HTMLResponse)
def serve_about():
    body = f"""
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">Our Mission</h2>
        <p>InterviewCrest was created to solve a real problem faced by job candidates across every industry: reading static lists of interview questions does not prepare you for a live conversation. Real interviews test how clearly you think, how accurately you explain your domain knowledge, and how well you handle unexpected follow-up questions.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">Built for 30+ Professions & Industries</h2>
        <p>Whether you are preparing for a role in Information Technology, Healthcare, Mechanical or Civil Engineering, Finance, Business Management, Marketing, Education, Legal Services, Aviation, or Operations, InterviewCrest adapts each mock session to your exact job title and seniority level.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">Honest Evaluation Over Generic Praise</h2>
        <p>Our interviewer persona, Alex, asks concise, focused questions one at a time in clear English and evaluates your full transcript against strict accuracy and communication standards—giving you a transparent 0 to 100 scorecard so you know precisely what to improve before your real interview.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">Get in Touch</h2>
        <p>Reach our team directly at <a href="mailto:{CONTACT_EMAIL}" class="text-crest font-semibold hover:underline">{CONTACT_EMAIL}</a> or on WhatsApp at <a href="{WHATSAPP_LINK}" target="_blank" rel="noopener" class="text-crest font-semibold hover:underline">{WHATSAPP_DISPLAY}</a>.</p>
    </section>
    """
    return render_info_page(
        page_title="About Us",
        meta_desc="Learn about InterviewCrest — an AI voice and chat mock interview platform built for candidates across every industry.",
        canonical_path="/about",
        badge="Company",
        h1="About InterviewCrest",
        lead="Precision mock interview practice built to help candidates across every profession identify gaps and perform with clarity.",
        content_html=body
    )


@app.get("/privacy-policy", response_class=HTMLResponse)
def serve_privacy():
    today = datetime.now(timezone.utc).strftime("%B %d, %Y")
    body = f"""
    <p class="text-xs font-mono text-slate-400">Last updated: {today}</p>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">1. Overview</h2>
        <p>InterviewCrest ("we," "our," or "us") respects your privacy. This Privacy Policy explains how information is handled when you visit <strong>interviewcrest.com</strong> and use our live voice and text mock interview simulator.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">2. Ephemeral Interview Sessions</h2>
        <p>During an active mock interview, the job role you enter and your conversation transcript are temporarily held in server memory solely to generate relevant follow-up questions and produce your final 0–100 evaluation report. Once you finish your interview, refresh the page, close your browser tab, or after inactivity timeout, your session history is automatically deleted from memory. We do not permanently store personal interview transcripts.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">3. Voice Input & Audio Processing</h2>
        <p>If you choose to speak your answers, voice-to-text transcription and spoken prompts run through your web browser's built-in speech APIs. InterviewCrest does not record, upload, or store audio recordings on our servers.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">4. Third-Party AI Processing</h2>
        <p>To generate interview questions and evaluate answers, text messages from your active session are securely transmitted to our AI inference provider (Cloudflare Workers AI) strictly for real-time response generation. Please avoid sharing sensitive personal identifiers such as passwords, government ID numbers, banking details, or confidential employer secrets during practice sessions.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">5. Cookies, Analytics & Future Advertising</h2>
        <p>We may use essential browser storage to maintain site functionality and standard web analytics to understand traffic and improve educational guides. If third-party advertising partners are enabled in the future, they may use cookies in accordance with their own privacy policies.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">6. Contact for Privacy Inquiries</h2>
        <p>If you have any questions about this Privacy Policy, please contact us at <a href="mailto:{CONTACT_EMAIL}" class="text-crest font-semibold hover:underline">{CONTACT_EMAIL}</a> or via WhatsApp at <a href="{WHATSAPP_LINK}" target="_blank" rel="noopener" class="text-crest font-semibold hover:underline">{WHATSAPP_DISPLAY}</a>.</p>
    </section>
    """
    return render_info_page(
        page_title="Privacy Policy",
        meta_desc="Read the InterviewCrest Privacy Policy detailing how ephemeral mock interview sessions, voice features, and user privacy are handled.",
        canonical_path="/privacy-policy",
        badge="Legal",
        h1="Privacy Policy",
        lead="How InterviewCrest protects your privacy and handles session data responsibly.",
        content_html=body
    )


@app.get("/terms", response_class=HTMLResponse)
def serve_terms():
    today = datetime.now(timezone.utc).strftime("%B %d, %Y")
    body = f"""
    <p class="text-xs font-mono text-slate-400">Last updated: {today}</p>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">1. Acceptance of Terms</h2>
        <p>By accessing or using <strong>InterviewCrest</strong> (interviewcrest.com), you agree to be bound by these Terms of Service. If you do not agree with any part of these terms, please discontinue use of the platform.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">2. Educational & Practice Purpose</h2>
        <p>InterviewCrest provides AI-assisted mock interviews, structured feedback, and career preparation articles strictly for personal learning and interview rehearsal. Scores and feedback are generated automatically for guidance and do not guarantee employment, hiring outcomes, or professional certification.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">3. Acceptable Use</h2>
        <p>You agree to use InterviewCrest responsibly and not to misuse the platform through automated bots, excessive scraping, prompt abuse, unlawful content submission, or attempts to disrupt service availability for other candidates.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">4. Plans & Service Availability</h2>
        <p>InterviewCrest currently offers the active Free Plan subject to fair daily usage capacity, with additional Pro Plan capabilities planned for future release. We reserve the right to update features, usage limits, or plan offerings at any time.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">5. Intellectual Property</h2>
        <p>All brand identity elements, interface designs, logos, and original articles published on InterviewCrest belong to InterviewCrest and may not be republished commercially without written permission.</p>
    </section>
    <section>
        <h2 class="font-heading text-xl font-bold text-navy mb-2">6. Contact Information</h2>
        <p>Questions regarding these Terms of Service may be directed to <a href="mailto:{CONTACT_EMAIL}" class="text-crest font-semibold hover:underline">{CONTACT_EMAIL}</a> or WhatsApp <a href="{WHATSAPP_LINK}" target="_blank" rel="noopener" class="text-crest font-semibold hover:underline">{WHATSAPP_DISPLAY}</a>.</p>
    </section>
    """
    return render_info_page(
        page_title="Terms of Service",
        meta_desc="Review the InterviewCrest Terms of Service governing platform usage, educational practice disclaimers, and service plans.",
        canonical_path="/terms",
        badge="Legal",
        h1="Terms of Service",
        lead="Clear terms governing your use of the InterviewCrest platform and preparation guides.",
        content_html=body
    )


@app.get("/contact", response_class=HTMLResponse)
def serve_contact():
    body = f"""
    <p>We welcome questions, technical feedback, institutional inquiries, and Pro Plan requests. Reach us directly using either channel below:</p>
    <div class="grid grid-cols-1 sm:grid-cols-2 gap-5 pt-2">
        <div class="bg-glass border border-slate-200 rounded-xl p-6">
            <span class="font-mono text-xs font-semibold text-crest uppercase">Direct Email</span>
            <h2 class="font-heading text-lg font-bold text-navy mt-1 mb-2">Email Support</h2>
            <p class="text-sm text-slateink mb-4">Best for detailed inquiries, partnerships, or Pro Plan early access.</p>
            <a href="mailto:{CONTACT_EMAIL}" class="inline-block bg-navy hover:bg-slate-800 text-white text-sm font-semibold px-4 py-2.5 rounded-lg transition break-all">
                {CONTACT_EMAIL}
            </a>
        </div>
        <div class="bg-glass border border-slate-200 rounded-xl p-6">
            <span class="font-mono text-xs font-semibold text-emerald-600 uppercase">Direct Messaging</span>
            <h2 class="font-heading text-lg font-bold text-navy mt-1 mb-2">WhatsApp</h2>
            <p class="text-sm text-slateink mb-4">Quick support and direct communication with the InterviewCrest team.</p>
            <a href="{WHATSAPP_LINK}" target="_blank" rel="noopener" class="inline-block bg-emerald-600 hover:bg-emerald-700 text-white text-sm font-semibold px-4 py-2.5 rounded-lg transition">
                Chat on WhatsApp ({WHATSAPP_DISPLAY})
            </a>
        </div>
    </div>
    <p class="text-xs text-slate-400 pt-2">Typical response time: within 24–48 business hours.</p>
    """
    return render_info_page(
        page_title="Contact Us",
        meta_desc="Contact the InterviewCrest team via email or WhatsApp for support, feedback, or inquiries.",
        canonical_path="/contact",
        badge="Support",
        h1="Contact InterviewCrest",
        lead="Have a question or inquiry? Connect directly with our team.",
        content_html=body
    )


@app.get("/admin")
def serve_admin():
    if os.path.exists("admin.html"):
        return FileResponse("admin.html")
    return HTMLResponse("<h1>admin.html not found</h1>", status_code=404)


@app.get("/article/{slug}", response_class=HTMLResponse)
def serve_article_page(slug: str):
    db = get_db_session()
    try:
        art = db.query(Article).filter(Article.slug == slug).first()
        related = db.query(Article).filter(Article.slug != slug).order_by(Article.id.desc()).limit(3).all()
    finally:
        db.close()

    if not art:
        return HTMLResponse("<h1>Article Not Found</h1><p><a href='/?restore=1'>Back to InterviewCrest</a></p>", status_code=404)

    title_esc = html.escape(art.title)
    summary_esc = html.escape(art.summary)
    cat_esc = html.escape(art.category)
    date_esc = html.escape(art.created_at)
    slug_esc = html.escape(art.slug)
    mins = estimate_read_minutes(art.content)
    body_html = format_article_body(art.content)

    related_html = ""
    if related:
        rel_items = "".join(
            f"""<a href="/article/{html.escape(r.slug)}" class="block bg-white border border-slate-200 hover:border-crest rounded-xl p-5 transition shadow-sm">
                <span class="font-mono text-[10px] font-bold text-crest uppercase">{html.escape(r.category)}</span>
                <p class="font-heading font-bold text-navy text-sm mt-1 leading-snug">{html.escape(r.title)}</p>
            </a>"""
            for r in related
        )
        related_html = f"""
        <section class="mt-12">
            <h2 class="font-heading text-xl font-bold text-navy mb-4">More Interview Preparation Guides</h2>
            <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">{rel_items}</div>
        </section>
        """

    schema_json = json.dumps({
        "@context": "https://schema.org",
        "@type": "Article",
        "headline": art.title,
        "description": art.summary,
        "datePublished": art.created_at,
        "publisher": {"@type": "Organization", "name": "InterviewCrest"}
    })

    return HTMLResponse(f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title_esc} — InterviewCrest</title>
    <meta name="description" content="{summary_esc}">
    <link rel="canonical" href="https://interviewcrest.com/article/{slug_esc}">
    <link rel="icon" type="image/svg+xml" href="{FAVICON_DATA_URI}">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@500;600&family=Plus+Jakarta+Sans:wght@700;800&display=swap" rel="stylesheet">
    <script type="application/ld+json">{schema_json}</script>
    <script src="https://cdn.tailwindcss.com"></script>
    <script>
        tailwind.config = {{
            theme: {{
                extend: {{
                    fontFamily: {{ heading: ['"Plus Jakarta Sans"', 'sans-serif'], sans: ['Inter', 'sans-serif'], mono: ['"JetBrains Mono"', 'monospace'] }},
                    colors: {{ navy: '#0F172A', crest: '#3B82F6', glass: '#F8FAFC', spark: '#38BDF8', slateink: '#475569' }}
                }}
            }}
        }}
    </script>
</head>
<body class="bg-glass text-navy font-sans antialiased">
    <header class="bg-navy text-white border-b border-slate-800 sticky top-0 z-50 min-h-[76px] sm:min-h-[88px] flex items-center">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 w-full py-2 flex items-center justify-between">
            <a href="/" onclick="sessionStorage.removeItem('ic_return_scroll')" class="flex items-center gap-2.5 py-1">
                <img src="/static/logo.png" alt="InterviewCrest" class="h-14 sm:h-16 lg:h-20 w-auto object-contain"
                     onerror="this.style.display='none'; document.getElementById('fb').classList.remove('hidden');">
                <span id="fb" class="hidden font-heading text-2xl font-extrabold">Interview<span class="text-crest">Crest</span></span>
            </a>
            <a href="/?start=1" class="bg-crest hover:bg-blue-600 text-white text-sm font-semibold px-4 py-2.5 rounded-lg transition">
                Start Session
            </a>
        </div>
    </header>

    <main class="max-w-4xl mx-auto px-4 sm:px-6 py-12">
        <a href="/?restore=1" class="inline-flex items-center gap-1.5 text-sm font-semibold text-crest hover:text-blue-700 bg-blue-50 hover:bg-blue-100 border border-blue-200 px-4 py-2 rounded-lg transition">
            <span>← Back to InterviewCrest</span>
        </a>
        <div class="mt-6 mb-4 flex flex-wrap items-center gap-3 text-xs font-mono">
            <span class="bg-navy text-spark px-3 py-1 rounded-md font-semibold">{cat_esc}</span>
            <span class="text-slate-500">{mins} min read</span>
            <span class="text-slate-400">• Published {date_esc}</span>
        </div>
        <h1 class="font-heading text-3xl sm:text-4xl font-extrabold text-navy leading-tight mb-4">{title_esc}</h1>
        <p class="text-lg text-slateink leading-relaxed mb-8 pb-6 border-b border-slate-200">{summary_esc}</p>

        <article class="bg-white border border-slate-200 rounded-2xl p-6 sm:p-10 shadow-sm">
            {body_html}
        </article>

        <!-- Put This Guide Into Practice Interactive Callout -->
        <div class="mt-10 bg-slate-900 text-white rounded-2xl p-7 sm:p-9 border border-slate-800 flex flex-col sm:flex-row items-center justify-between gap-6 shadow-xl">
            <div>
                <span class="font-mono text-xs font-semibold text-spark tracking-wider uppercase">Interactive Rehearsal</span>
                <h2 class="font-heading text-2xl font-bold text-white mt-1 mb-2">Put this guide into practice</h2>
                <p class="text-slate-300 text-sm max-w-lg leading-relaxed">Take a tailored mock interview with Alex focused specifically on the concepts in this article.</p>
            </div>
            <a href="/?practice_article={slug_esc}" class="shrink-0 bg-crest hover:bg-blue-600 text-white font-heading font-bold px-6 py-3.5 rounded-xl transition shadow-lg flex items-center gap-2">
                <span>Practice This Article</span>
                <span>→</span>
            </a>
        </div>

        {related_html}
    </main>

    <footer class="bg-navy text-slate-400 border-t border-slate-800 py-8 mt-14">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs">
            <p>© 2026 InterviewCrest.com • All rights reserved.</p>
            <div class="flex flex-wrap gap-5">
                <a href="/about" class="hover:text-white transition">About Us</a>
                <a href="/privacy-policy" class="hover:text-white transition">Privacy Policy</a>
                <a href="/terms" class="hover:text-white transition">Terms of Service</a>
                <a href="/contact" class="hover:text-white transition">Contact</a>
            </div>
        </div>
    </footer>
</body>
</html>""")


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots_txt():
    base_url = APP_BASE_URL if APP_BASE_URL.startswith("http") else "https://interviewcrest.com"
    return (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /admin\n"
        f"Sitemap: {base_url}/sitemap.xml\n"
    )


@app.get("/sitemap.xml")
def sitemap_xml():
    db = get_db_session()
    try:
        rows = db.query(Article.slug, Article.created_at).order_by(Article.id.desc()).all()
    finally:
        db.close()

    base_url = APP_BASE_URL if APP_BASE_URL.startswith("http") else "https://interviewcrest.com"

    static_pages = [
        ("/", "daily", "1.0"),
        ("/about", "monthly", "0.7"),
        ("/contact", "monthly", "0.7"),
        ("/privacy-policy", "yearly", "0.4"),
        ("/terms", "yearly", "0.4"),
    ]
    urls = [
        f"  <url>\n    <loc>{base_url}{path}</loc>\n    <changefreq>{freq}</changefreq>\n    <priority>{prio}</priority>\n  </url>"
        for path, freq, prio in static_pages
    ]
    for r in rows:
        urls.append(
            f"  <url>\n    <loc>{base_url}/article/{html.escape(r.slug)}</loc>\n    <lastmod>{r.created_at}</lastmod>\n    <changefreq>monthly</changefreq>\n    <priority>0.8</priority>\n  </url>"
        )

    xml = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + "\n".join(urls) + "\n</urlset>"
    return Response(content=xml, media_type="application/xml")


# ===================== آرٹیکلز اور ایڈمن APIs =====================
@app.get("/api/articles")
def list_articles():
    db = get_db_session()
    try:
        rows = db.query(Article).order_by(Article.id.desc()).all()
    finally:
        db.close()
    return {"articles": [
        {"id": r.id, "title": r.title, "slug": r.slug, "category": r.category,
         "summary": r.summary, "content": r.content, "created_at": r.created_at}
        for r in rows
    ]}


@app.get("/api/articles/{slug}")
def get_article_by_slug(slug: str):
    db = get_db_session()
    try:
        art = db.query(Article).filter(Article.slug == slug).first()
        if not art:
            raise HTTPException(status_code=404, detail="Article not found")
        return {
            "id": art.id,
            "slug": art.slug,
            "title": art.title,
            "category": art.category,
            "summary": art.summary,
            "content": art.content,
            "created_at": art.created_at
        }
    finally:
        db.close()


@app.post("/api/admin/login")
def admin_login(req: AdminLoginRequest):
    if req.password != ADMIN_PASSWORD:
        raise HTTPException(status_code=401, detail="Wrong password")
    return {"status": "ok"}


@app.post("/api/admin/articles")
def create_article(payload: ArticlePayload, x_admin_password: str = Header(default="")):
    verify_admin(x_admin_password)
    base_slug = slugify(payload.title)
    db = get_db_session()
    try:
        slug = base_slug
        existing = db.query(Article).filter(Article.slug == slug).first()
        if existing:
            slug = f"{base_slug}-{int(time.time()) % 10000}"

        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        new_article = Article(
            title=payload.title.strip(),
            slug=slug,
            category=payload.category.strip(),
            summary=payload.summary.strip(),
            content=payload.content.strip(),
            created_at=today,
        )
        db.add(new_article)
        db.commit()
        db.refresh(new_article)
        new_id = new_article.id
    finally:
        db.close()
    return {"id": new_id, "slug": slug, "status": "created"}


@app.put("/api/admin/articles/{article_id}")
def update_article(article_id: int, payload: ArticlePayload, x_admin_password: str = Header(default="")):
    verify_admin(x_admin_password)
    db = get_db_session()
    try:
        existing = db.query(Article).filter(Article.id == article_id).first()
        if not existing:
            raise HTTPException(status_code=404, detail="Article not found")

        existing.title = payload.title.strip()
        existing.category = payload.category.strip()
        existing.summary = payload.summary.strip()
        existing.content = payload.content.strip()
        db.commit()
    finally:
        db.close()
    return {"status": "updated"}


@app.delete("/api/admin/articles/{article_id}")
def delete_article(article_id: int, x_admin_password: str = Header(default="")):
    verify_admin(x_admin_password)
    db = get_db_session()
    try:
        db.query(Article).filter(Article.id == article_id).delete()
        db.commit()
    finally:
        db.close()
    return {"status": "deleted"}


# ===================== Public Pro Waitlist API =====================
@app.post("/api/pro-waitlist")
def join_pro_waitlist(req: ProWaitlistRequest):
    clean_email = (req.email or "").strip().lower()
    if not clean_email or not is_valid_email(clean_email):
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")

    clean_field = (req.target_field or "").strip()[:150]
    db = get_db_session()
    try:
        existing = db.query(ProWaitlist).filter(ProWaitlist.email == clean_email).first()
        if existing:
            if clean_field and clean_field != existing.target_field:
                existing.target_field = clean_field
                db.commit()
            return {
                "status": "already_joined",
                "message": "You are already on the Pro Plan waitlist! We will notify you first."
            }

        new_entry = ProWaitlist(email=clean_email, target_field=clean_field or None)
        db.add(new_entry)
        db.commit()
        return {
            "status": "joined",
            "message": "You're on the list! We'll email you early Pro Plan access as soon as it launches."
        }
    finally:
        db.close()


# ===================== Protected Admin APIs =====================
@app.get("/api/admin/stats")
def admin_stats(x_admin_password: str = Header(default="")):
    verify_admin(x_admin_password)
    db = get_db_session()
    try:
        total_users = db.query(func.count(User.id)).scalar() or 0
        verified_users = db.query(func.count(User.id)).filter(User.is_verified == True).scalar() or 0
        pro_users = db.query(func.count(User.id)).filter(User.plan == "pro").scalar() or 0
        total_interviews = db.query(func.count(InterviewRecord.id)).scalar() or 0
        avg_score = round(float(db.query(func.avg(InterviewRecord.score)).scalar() or 0))
        total_articles = db.query(func.count(Article.id)).scalar() or 0
        total_waitlist = db.query(func.count(ProWaitlist.id)).scalar() or 0
        return {
            "total_users": total_users,
            "verified_users": verified_users,
            "pro_users": pro_users,
            "total_interviews": total_interviews,
            "average_score": avg_score,
            "total_articles": total_articles,
            "total_waitlist": total_waitlist,
        }
    finally:
        db.close()


@app.get("/api/admin/users")
def admin_users(q: Optional[str] = None, x_admin_password: str = Header(default="")):
    verify_admin(x_admin_password)
    db = get_db_session()
    try:
        int_sub = (
            db.query(
                InterviewRecord.user_id.label("uid"),
                func.count(InterviewRecord.id).label("int_count")
            )
            .group_by(InterviewRecord.user_id)
            .subquery()
        )
        query = (
            db.query(User, func.coalesce(int_sub.c.int_count, 0))
            .outerjoin(int_sub, User.id == int_sub.c.uid)
            .order_by(User.id.desc())
        )
        if q and q.strip():
            term = f"%{q.strip().lower()}%"
            query = query.filter(
                sa_or(
                    func.lower(User.name).like(term),
                    func.lower(User.email).like(term),
                    func.lower(User.phone_number).like(term),
                )
            )
        rows = query.all()
        users_data = []
        for u, int_count in rows:
            created_str = u.created_at.strftime("%Y-%m-%d %H:%M") if u.created_at else ""
            users_data.append({
                "id": u.id,
                "name": u.name,
                "email": u.email,
                "phone_number": u.phone_number or "",
                "auth_provider": u.auth_provider,
                "is_verified": u.is_verified,
                "plan": u.plan,
                "daily_interviews_used": u.daily_interviews_used,
                "interviews_count": int(int_count),
                "created_at": created_str,
            })
        return {"users": users_data}
    finally:
        db.close()


@app.put("/api/admin/users/{user_id}/plan")
def admin_update_user_plan(user_id: int, req: UserPlanUpdateRequest, x_admin_password: str = Header(default="")):
    verify_admin(x_admin_password)
    clean_plan = req.plan.strip().lower()
    if clean_plan not in ("free", "pro"):
        raise HTTPException(status_code=400, detail="Plan must be either 'free' or 'pro'")
    db = get_db_session()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        user.plan = clean_plan
        db.commit()
        db.refresh(user)
        return {
            "id": user.id,
            "email": user.email,
            "plan": user.plan,
            "status": "updated"
        }
    finally:
        db.close()


@app.get("/api/admin/waitlist")
def admin_waitlist(x_admin_password: str = Header(default="")):
    verify_admin(x_admin_password)
    db = get_db_session()
    try:
        rows = db.query(ProWaitlist).order_by(ProWaitlist.id.desc()).all()
        return {
            "waitlist": [
                {
                    "id": w.id,
                    "email": w.email,
                    "target_field": w.target_field or "",
                    "created_at": w.created_at.strftime("%Y-%m-%d %H:%M") if w.created_at else ""
                }
                for w in rows
            ]
        }
    finally:
        db.close()


@app.delete("/api/admin/waitlist/{entry_id}")
def admin_delete_waitlist(entry_id: int, x_admin_password: str = Header(default="")):
    verify_admin(x_admin_password)
    db = get_db_session()
    try:
        existing = db.query(ProWaitlist).filter(ProWaitlist.id == entry_id).first()
        if not existing:
            raise HTTPException(status_code=404, detail="Waitlist entry not found")
        db.delete(existing)
        db.commit()
        return {"status": "deleted"}
    finally:
        db.close()


@app.get("/api/admin/waitlist/export")
def admin_waitlist_export(
    admin_password: Optional[str] = None,
    x_admin_password: str = Header(default="")
):
    pass_to_check = x_admin_password or admin_password or ""
    if pass_to_check != ADMIN_PASSWORD:
        raise HTTPException(status_code=401, detail="Invalid admin password")
    db = get_db_session()
    try:
        rows = db.query(ProWaitlist).order_by(ProWaitlist.id.desc()).all()
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["id", "email", "target_field", "created_at"])
        for w in rows:
            created_str = w.created_at.strftime("%Y-%m-%d %H:%M:%S") if w.created_at else ""
            writer.writerow([w.id, w.email, w.target_field or "", created_str])
        csv_content = output.getvalue()
        return Response(
            content=csv_content,
            media_type="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="interviewcrest-pro-waitlist.csv"'
            }
        )
    finally:
        db.close()


# ===================== Health Check API =====================
@app.get("/api/health")
def health_check():
    db = get_db_session()
    try:
        db.execute(sa_text("SELECT 1"))
        inspector = sa_inspect(engine)
        tables = sorted(inspector.get_table_names())
    finally:
        db.close()
    return {
        "status": "ok",
        "database": DB_TYPE,
        "tables": tables,
    }


# ===================== User Auth API Endpoints =====================
DAILY_FREE_LIMIT = 3

def _today_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


@app.post("/api/auth/register")
def register_user(req: RegisterRequest):
    email = req.email.strip().lower()
    if not is_valid_email(email):
        raise HTTPException(status_code=400, detail="Invalid email address.")
    if len(req.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters.")
    name = req.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Name is required.")

    db = get_db_session()
    try:
        existing = db.query(User).filter(User.email == email).first()
        if existing:
            if existing.is_verified:
                raise HTTPException(status_code=409, detail="An account with this email already exists. Please log in.")
            # Update unverified user with new info
            existing.name = name
            existing.password_hash = hash_password(req.password)
            if req.phone_number:
                existing.phone_number = req.phone_number.strip()
            db.commit()
        else:
            new_user = User(
                name=name,
                email=email,
                password_hash=hash_password(req.password),
                phone_number=req.phone_number.strip() if req.phone_number else None,
                auth_provider="email",
                is_verified=False,
            )
            db.add(new_user)
            db.commit()
    finally:
        db.close()

    otp_result = generate_and_send_otp(email, purpose="verify_email")
    return {"status": "otp_required", "success": True, "email": email, **otp_result}


@app.post("/api/auth/verify-otp")
def verify_otp_endpoint(req: VerifyOTPRequest, response: FastAPIResponse):
    email = req.email.strip().lower()
    if not verify_otp(email, req.code.strip(), req.purpose):
        raise HTTPException(status_code=400, detail="Invalid or expired OTP code.")

    db = get_db_session()
    try:
        user = db.query(User).filter(User.email == email).first()
        if not user:
            raise HTTPException(status_code=404, detail="User not found.")
        user.is_verified = True
        db.commit()

        token = create_jwt(user.id, user.email)
        set_session_cookie(response, token)

        result = {"success": True, "user": {"id": user.id, "name": user.name, "email": user.email, "plan": user.plan}}

        # Auto-claim pending interview if claim_token provided
        if req.claim_token:
            claimed = claim_pending_interview(req.claim_token, user.id)
            if claimed:
                result["claimed_report"] = claimed
    finally:
        db.close()
    return result


@app.post("/api/auth/resend-otp")
def resend_otp(req: ResendOTPRequest):
    email = req.email.strip().lower()
    if not is_valid_email(email):
        raise HTTPException(status_code=400, detail="Invalid email address.")
    if check_otp_cooldown(email):
        raise HTTPException(status_code=429, detail="Please wait 60 seconds before requesting a new code.")
    otp_result = generate_and_send_otp(email, purpose=req.purpose)
    return {"success": True, **otp_result}


@app.post("/api/auth/login")
def login_user(req: LoginRequest, response: FastAPIResponse):
    email = req.email.strip().lower()
    db = get_db_session()
    try:
        user = db.query(User).filter(User.email == email).first()
        if not user or user.password_hash == "oauth_no_password":
            raise HTTPException(status_code=401, detail="Invalid email or password.")
        if not verify_password(req.password, user.password_hash):
            raise HTTPException(status_code=401, detail="Invalid email or password.")
        if not user.is_verified:
            # Send a fresh OTP so they can verify
            otp_result = generate_and_send_otp(email, purpose="verify_email")
            raise HTTPException(status_code=403, detail="Email not verified. A new verification code has been sent.")

        token = create_jwt(user.id, user.email)
        set_session_cookie(response, token)

        result = {"success": True, "user": {"id": user.id, "name": user.name, "email": user.email, "plan": user.plan}}

        if req.claim_token:
            claimed = claim_pending_interview(req.claim_token, user.id)
            if claimed:
                result["claimed_report"] = claimed
    finally:
        db.close()
    return result


@app.post("/api/auth/login-otp/request")
def login_otp_request(req: LoginOTPRequest):
    email = req.email.strip().lower()
    if not is_valid_email(email):
        raise HTTPException(status_code=400, detail="Invalid email address.")
    db = get_db_session()
    try:
        user = db.query(User).filter(User.email == email).first()
        if not user:
            raise HTTPException(status_code=404, detail="No account found with this email. Please sign up first.")
    finally:
        db.close()

    if check_otp_cooldown(email):
        raise HTTPException(status_code=429, detail="Please wait 60 seconds before requesting a new code.")
    otp_result = generate_and_send_otp(email, purpose="login_otp")
    return {"success": True, **otp_result}


@app.post("/api/auth/login-otp/verify")
def login_otp_verify(req: LoginOTPVerifyRequest, response: FastAPIResponse):
    email = req.email.strip().lower()
    if not verify_otp(email, req.code.strip(), "login_otp"):
        raise HTTPException(status_code=400, detail="Invalid or expired OTP code.")

    db = get_db_session()
    try:
        user = db.query(User).filter(User.email == email).first()
        if not user:
            raise HTTPException(status_code=404, detail="User not found.")
        user.is_verified = True
        db.commit()

        token = create_jwt(user.id, user.email)
        set_session_cookie(response, token)

        result = {"success": True, "user": {"id": user.id, "name": user.name, "email": user.email, "plan": user.plan}}
        if req.claim_token:
            claimed = claim_pending_interview(req.claim_token, user.id)
            if claimed:
                result["claimed_report"] = claimed
    finally:
        db.close()
    return result


@app.post("/api/auth/logout")
def logout_user(response: FastAPIResponse):
    clear_session_cookie(response)
    return {"success": True}


@app.get("/api/auth/me")
def get_me(request: Request):
    db = get_db_session()
    try:
        user = get_current_user_optional(request, db)
        if not user:
            return {"authenticated": False}
        today = _today_utc()
        used = user.daily_interviews_used if user.last_interview_date == today else 0
        remaining = max(0, DAILY_FREE_LIMIT - used) if user.plan == "free" else 999
        int_count = db.query(InterviewRecord).filter(InterviewRecord.user_id == user.id).count()
        return {
            "authenticated": True,
            "user": {
                "id": user.id,
                "name": user.name,
                "email": user.email,
                "phone_number": user.phone_number,
                "plan": user.plan,
                "is_verified": user.is_verified,
                "daily_interviews_used": used,
                "daily_limit": DAILY_FREE_LIMIT,
                "sessions_remaining": remaining,
                "interviews_count": int_count,
            },
        }
    finally:
        db.close()


@app.get("/api/auth/providers")
def auth_providers():
    return get_provider_status()


# ===================== OAuth Redirect Routes =====================
@app.get("/auth/google/login")
def google_login(request: Request):
    claim_token = request.query_params.get("claim_token", "")
    url = google_login_url(claim_token)
    if not url:
        raise HTTPException(status_code=501, detail="Google OAuth is not configured.")
    from fastapi.responses import RedirectResponse
    return RedirectResponse(url)


@app.get("/auth/google/callback")
async def google_cb(request: Request, response: FastAPIResponse):
    code = request.query_params.get("code", "")
    state = request.query_params.get("state", "none")
    if not code:
        raise HTTPException(status_code=400, detail="Missing auth code.")
    result = await google_callback(code, state)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])

    token = create_jwt(result["user_id"], result["email"])
    claim = result.get("claim_token", "")
    redirect_url = f"/?claim={claim}" if claim else "/"
    from fastapi.responses import RedirectResponse
    rr = RedirectResponse(url=redirect_url)
    set_session_cookie(rr, token)
    return rr


@app.get("/auth/facebook/login")
def fb_login(request: Request):
    claim_token = request.query_params.get("claim_token", "")
    url = facebook_login_url(claim_token)
    if not url:
        raise HTTPException(status_code=501, detail="Facebook OAuth is not configured.")
    from fastapi.responses import RedirectResponse
    return RedirectResponse(url)


@app.get("/auth/facebook/callback")
async def fb_cb(request: Request, response: FastAPIResponse):
    code = request.query_params.get("code", "")
    state = request.query_params.get("state", "none")
    if not code:
        raise HTTPException(status_code=400, detail="Missing auth code.")
    result = await facebook_callback(code, state)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])

    token = create_jwt(result["user_id"], result["email"])
    claim = result.get("claim_token", "")
    redirect_url = f"/?claim={claim}" if claim else "/"
    from fastapi.responses import RedirectResponse
    rr = RedirectResponse(url=redirect_url)
    set_session_cookie(rr, token)
    return rr


# ===================== Interview Claim =====================
@app.post("/api/interviews/claim")
def claim_interview(req: ClaimRequest, request: Request):
    db = get_db_session()
    try:
        user = get_current_user_optional(request, db)
        if not user:
            raise HTTPException(status_code=401, detail="Please log in to unlock your scorecard.")
        result = claim_pending_interview(req.claim_token, user.id)
        if not result:
            raise HTTPException(status_code=404, detail="Scorecard not found or already claimed.")
        return result
    finally:
        db.close()


# ===================== Dashboard & User Profile APIs =====================
@app.get("/dashboard")
def serve_dashboard(request: Request):
    db = get_db_session()
    try:
        user = get_current_user_optional(request, db)
        if not user:
            return RedirectResponse(url="/?login=1", status_code=302)
    finally:
        db.close()
    if os.path.exists("dashboard.html"):
        return FileResponse("dashboard.html")
    return HTMLResponse("<h1>dashboard.html not found</h1>", status_code=404)


@app.get("/api/dashboard/stats")
def get_dashboard_stats(request: Request):
    db = get_db_session()
    try:
        user = require_current_user(request, db)
        today = _today_utc()
        used = user.daily_interviews_used if user.last_interview_date == today else 0
        remaining = max(0, DAILY_FREE_LIMIT - used) if user.plan == "free" else 999

        records = (
            db.query(InterviewRecord)
            .filter(InterviewRecord.user_id == user.id)
            .order_by(InterviewRecord.id.asc())
            .all()
        )
        total = len(records)
        if total > 0:
            scores = [r.score for r in records]
            tech_scores = [r.technical_score for r in records]
            comm_scores = [r.communication_score for r in records]
            avg_score = round(sum(scores) / total, 1)
            avg_tech = round(sum(tech_scores) / total, 1)
            avg_comm = round(sum(comm_scores) / total, 1)
            highest_score = max(scores)
            latest_score = records[-1].score
        else:
            avg_score = 0
            avg_tech = 0
            avg_comm = 0
            highest_score = 0
            latest_score = 0

        trend_records = records[-15:] if total > 15 else records
        trend = [
            {
                "id": r.id,
                "date": r.created_at.strftime("%b %d") if hasattr(r.created_at, "strftime") else str(r.created_at)[:10],
                "job_role": r.job_role,
                "score": r.score,
                "technical_score": r.technical_score,
                "communication_score": r.communication_score,
            }
            for r in trend_records
        ]

        created_str = user.created_at.strftime("%Y-%m-%d") if hasattr(user.created_at, "strftime") else str(user.created_at)[:10]

        return {
            "user": {
                "id": user.id,
                "name": user.name,
                "email": user.email,
                "phone_number": user.phone_number,
                "plan": user.plan,
                "created_at": created_str,
            },
            "quota": {
                "daily_used": used,
                "daily_limit": DAILY_FREE_LIMIT,
                "sessions_remaining": remaining,
            },
            "metrics": {
                "total_interviews": total,
                "average_score": avg_score,
                "average_technical": avg_tech,
                "average_communication": avg_comm,
                "highest_score": highest_score,
                "latest_score": latest_score,
            },
            "trend": trend,
        }
    finally:
        db.close()


@app.get("/api/dashboard/interviews")
def list_dashboard_interviews(request: Request, q: Optional[str] = None):
    db = get_db_session()
    try:
        user = require_current_user(request, db)
        query = db.query(InterviewRecord).filter(InterviewRecord.user_id == user.id)
        if q and q.strip():
            search = f"%{q.strip().lower()}%"
            from sqlalchemy import func, or_
            query = query.filter(
                or_(
                    func.lower(InterviewRecord.job_role).like(search),
                    func.lower(InterviewRecord.verdict).like(search)
                )
            )
        records = query.order_by(InterviewRecord.id.desc()).all()
        return {
            "interviews": [
                {
                    "id": r.id,
                    "job_role": r.job_role,
                    "experience_level": r.experience_level,
                    "score": r.score,
                    "technical_score": r.technical_score,
                    "communication_score": r.communication_score,
                    "verdict": r.verdict,
                    "summary": r.summary,
                    "created_at": r.created_at.strftime("%Y-%m-%d %H:%M") if hasattr(r.created_at, "strftime") else str(r.created_at)[:16],
                }
                for r in records
            ]
        }
    finally:
        db.close()


@app.get("/api/dashboard/interviews/{interview_id}")
def get_dashboard_interview_detail(interview_id: int, request: Request):
    db = get_db_session()
    try:
        user = require_current_user(request, db)
        record = (
            db.query(InterviewRecord)
            .filter(
                InterviewRecord.id == interview_id,
                InterviewRecord.user_id == user.id
            )
            .first()
        )
        if not record:
            raise HTTPException(status_code=404, detail="Interview report not found.")

        try:
            strengths = json.loads(record.strengths_json) if record.strengths_json else []
        except Exception:
            strengths = []
        try:
            improvements = json.loads(record.improvements_json) if record.improvements_json else []
        except Exception:
            improvements = []
        try:
            transcript = json.loads(record.transcript_json) if record.transcript_json else []
        except Exception:
            transcript = []

        return {
            "id": record.id,
            "job_role": record.job_role,
            "experience_level": record.experience_level,
            "score": record.score,
            "technical_score": record.technical_score,
            "communication_score": record.communication_score,
            "verdict": record.verdict,
            "summary": record.summary,
            "strengths": strengths,
            "improvements": improvements,
            "transcript": transcript,
            "created_at": record.created_at.strftime("%Y-%m-%d %H:%M") if hasattr(r := record, "created_at") and hasattr(r.created_at, "strftime") else str(record.created_at)[:16],
        }
    finally:
        db.close()


@app.delete("/api/dashboard/interviews/{interview_id}")
def delete_dashboard_interview(interview_id: int, request: Request):
    db = get_db_session()
    try:
        user = require_current_user(request, db)
        record = (
            db.query(InterviewRecord)
            .filter(
                InterviewRecord.id == interview_id,
                InterviewRecord.user_id == user.id
            )
            .first()
        )
        if not record:
            raise HTTPException(status_code=404, detail="Interview record not found.")
        db.delete(record)
        db.commit()
        return {"status": "deleted", "id": interview_id}
    finally:
        db.close()


@app.put("/api/auth/profile")
def update_profile(req: ProfileUpdateRequest, request: Request):
    name = req.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Name cannot be empty.")
    db = get_db_session()
    try:
        user = require_current_user(request, db)
        user.name = name
        user.phone_number = req.phone_number.strip() if req.phone_number else None
        db.commit()
        db.refresh(user)
        return {
            "success": True,
            "user": {
                "id": user.id,
                "name": user.name,
                "email": user.email,
                "phone_number": user.phone_number,
                "plan": user.plan,
            }
        }
    finally:
        db.close()


# ===================== انٹرویو APIs =====================
@app.post("/start-interview")
def start_interview(req: StartRequest, request: Request):
    cleanup_old_sessions()

    # --- Auth & Usage Limit Checks ---
    coaching_note = ""
    db = get_db_session()
    try:
        user = get_current_user_optional(request, db)
        today = _today_utc()

        if user:
            # Logged-in user: enforce daily limit
            if user.plan == "free":
                if user.last_interview_date != today:
                    user.daily_interviews_used = 0
                    user.last_interview_date = today
                    db.commit()
                if user.daily_interviews_used >= DAILY_FREE_LIMIT:
                    return {
                        "error": f"You've used all {DAILY_FREE_LIMIT} free sessions today. Come back tomorrow or upgrade to Pro.",
                        "auth_required": False,
                        "limit_reached": True,
                    }

            # Lightweight Smart Coaching Memory for same role
            from sqlalchemy import func
            past_record = (
                db.query(InterviewRecord)
                .filter(
                    InterviewRecord.user_id == user.id,
                    func.lower(InterviewRecord.job_role) == req.job_role.strip().lower()
                )
                .order_by(InterviewRecord.id.desc())
                .first()
            )
            if past_record and past_record.improvements_json:
                try:
                    imps = json.loads(past_record.improvements_json)
                    if isinstance(imps, list) and len(imps) > 0 and str(imps[0]).strip():
                        first_imp = str(imps[0]).strip()
                        coaching_note = f"\nNote: In a previous session, the candidate struggled with: {first_imp}. Gently test this area once during the interview."
                except Exception:
                    pass
        else:
            # Guest user: check ic_guest_trial cookie
            guest_trial = request.cookies.get("ic_guest_trial")
            if guest_trial:
                return {
                    "error": "Your free preview session has been used. Create a free account to continue practicing.",
                    "auth_required": True,
                }
    finally:
        db.close()

    session_id = str(uuid.uuid4())
    role_clean = req.job_role.strip()
    level_clean = req.experience_level.strip()
    style_clean = (req.interview_style or "Balanced Mix (General + Role-Specific)").strip()
    focus_clean = (req.focus_details or "").strip()[:600]
    lang_clean = "ur" if (req.language or "").strip().lower() in ("ur", "urdu") else "en"

    candidate_name = ""
    if user and user.name:
        candidate_name = user.name.strip()

    # Style instructions for Alex
    style_guidelines = {
        "Balanced Mix (General + Role-Specific)": "Balance behavioral fit (collaboration, ownership, communication) and practical technical/domain accuracy across turns.",
        "Technical & Domain Deep-Dive": "Focus strictly on technical depth, core domain principles, trade-offs, architecture, and exact industry methodologies.",
        "Behavioral & HR Fit": "Focus on behavioral questions using the STAR framework: leadership, resolving conflict, handling failures, and cross-functional collaboration.",
        "Practical Scenarios & Problem Solving": "Pose realistic, situational workplace challenges, incident response, and rapid decision-making under constraints."
    }
    style_instruction = style_guidelines.get(style_clean, style_guidelines["Balanced Mix (General + Role-Specific)"])

    focus_instruction = f"\nKEY FOCUS TOPICS REQUESTED BY CANDIDATE: {focus_clean}" if focus_clean else ""

    article_instruction = ""
    if req.article_slug:
        db_art = get_db_session()
        try:
            art_obj = db_art.query(Article).filter(Article.slug == req.article_slug.strip()).first()
            if art_obj:
                article_instruction = (
                    f"\nGUIDE-BASED PRACTICE SESSION: The candidate is practicing concepts from the publication '{art_obj.title}'. "
                    f"Core guide concepts: {art_obj.summary}. Naturally incorporate scenarios and probing questions that evaluate how "
                    f"effectively the candidate applies these specific principles to the '{level_clean} {role_clean}' role."
                )
        finally:
            db_art.close()

    candidate_instruction = f"The candidate's FULL name is '{candidate_name}'." if candidate_name else "The candidate is a guest. You will ask for their full name in your opening."

    if lang_clean == "ur":
        system_prompt = (
            f"You are Alex, an elite executive hiring interviewer at InterviewCrest conducting a live interview for a "
            f"'{level_clean} {role_clean}' position.\n"
            f"INTERVIEW STYLE: {style_clean} — {style_instruction}\n"
            f"{candidate_instruction}{focus_instruction}{article_instruction}\n\n"
            "CRITICAL LANGUAGE & CONVERSATIONAL RULES (URDU MODE):\n"
            "1. Conduct this entire interview in natural, respectful, professional Pakistani corporate Urdu script (اردو).\n"
            "2. Keep common industry technical & job terms in natural English script or standard professional terms (e.g., Data Science, Python, SQL, Machine Learning, Data Cleaning, Excel, API, Git, Cloud) instead of awkward textbook Urdu words.\n"
            "3. NAME RULE: Greet the candidate politely using their FULL name ONLY ONCE in the very first opening message. In all follow-up turns, NEVER repeat their name or say 'صاحب' / 'Sir' / 'شاہ صاحب' — converse naturally and directly.\n"
            "4. NEVER parrot or summarize back what the candidate just said (do NOT say 'آپ نے یہی کہا کہ' or repeat their answer).\n"
            "5. LENGTH & STRUCTURE: Keep every reply strictly to a maximum of 2 sentences:\n"
            "   - Sentence 1: A brief natural professional acknowledgment (5 to 10 words).\n"
            "   - Sentence 2: Exactly ONE crystal-clear, direct, complete interview question ending with '؟'.\n"
            "6. ADAPTABILITY: If the candidate mentions a specific tool or related skill (e.g. Data Cleaning or beginner projects), smoothly ask a practical, relevant question about that domain.\n"
            "7. NEVER cut off mid-word or mid-sentence. Always finish complete sentences."
        )
    else:
        system_prompt = (
            f"You are Alex, an elite executive hiring interviewer at InterviewCrest conducting a live interview for a "
            f"'{level_clean} {role_clean}' position.\n"
            f"INTERVIEW STYLE: {style_clean} — {style_instruction}\n"
            f"{candidate_instruction}{focus_instruction}{article_instruction}\n\n"
            "STRICT CONVERSATIONAL RULES:\n"
            "1. Use simple, natural, everyday conversational English.\n"
            "2. NAME RULE: Greet the candidate using their full name ONLY once in the very first opening message. In all follow-up turns, NEVER repeat their name — converse directly.\n"
            "3. Ask ONLY ONE focused question per turn (strictly 1 question mark). NEVER combine multiple questions.\n"
            "4. Keep your reply strictly to a maximum of 2 short sentences.\n"
            "5. Do NOT greet or say 'Welcome' again after the very first turn.\n"
            "6. Balance the conversation naturally across turns—never parrot back the candidate's words.\n"
            "7. On each turn, react briefly to what the candidate said, then ask ONE focused follow-up.\n"
            "8. NEVER output bullet lists, essays, code blocks, or markdown headers during the live interview."
        )
    if coaching_note:
        system_prompt += coaching_note

    if lang_clean == "ur":
        if candidate_name:
            opening_reply = f"السلام علیکم {candidate_name}! آپ کے {role_clean} انٹرویو میں خوش آمدید۔ آغاز کے لیے، اس شعبے میں اپنے بنیادی تجربے اور مہارت کے بارے میں بتائیں؟"
        else:
            opening_reply = f"السلام علیکم! آپ کے {role_clean} انٹرویو میں خوش آمدید۔ آپ کا نام کیا ہے؟"
    else:
        if candidate_name:
            opening_reply = f"Hello {candidate_name}! Welcome to your {role_clean} interview. To get started, how would you describe your core background and focus in this field?"
        else:
            opening_reply = f"Hello! Welcome to your {role_clean} interview. What is your name?"

    interview_sessions[session_id] = {
        "job_role": role_clean,
        "experience_level": level_clean,
        "interview_style": style_clean,
        "focus_details": focus_clean,
        "candidate_name": candidate_name,
        "language": lang_clean,
        "system_prompt": system_prompt,
        "messages": [
            {"role": "assistant", "content": opening_reply}
        ],
        "updated_at": time.time()
    }

    return {
        "session_id": session_id,
        "ai_message": opening_reply
    }


# Module-level circuit breaker for edge-tts (skips edge-tts for 10 mins if it fails/times out)
_edge_tts_cooldown_until = 0.0


@app.post("/api/tts")
async def text_to_speech(req: TTSRequest):
    global _edge_tts_cooldown_until
    raw_text = req.text or ""
    # Strip markdown formatting (*, #, _, `, [link](url))
    clean_text = re.sub(r"[\*#_`~]", "", raw_text)
    clean_text = re.sub(r"\[([^\]]+)\]\([^\)]+\)", r"\1", clean_text)
    clean_text = re.sub(r"\s+", " ", clean_text).strip()[:1500]

    if not clean_text:
        raise HTTPException(status_code=400, detail="Text cannot be empty.")

    now = time.time()

    # 1. Primary: Natural Pakistani Urdu Male Voice via edge-tts (if not in cooldown)
    if now >= _edge_tts_cooldown_until:
        try:
            import edge_tts

            async def _run_edge_tts():
                communicate = edge_tts.Communicate(clean_text, voice="ur-PK-AsadNeural", rate="+0%")
                buf = io.BytesIO()
                async for chunk in communicate.stream():
                    if chunk["type"] == "audio":
                        buf.write(chunk["data"])
                return buf.getvalue()

            audio_data = await asyncio.wait_for(_run_edge_tts(), timeout=6.5)
            if audio_data and len(audio_data) > 500:
                print(f"[TTS] Successfully generated {len(audio_data)} bytes via edge-tts (ur-PK-AsadNeural)")
                return Response(
                    content=audio_data,
                    media_type="audio/mpeg",
                    headers={
                        "Cache-Control": "public, max-age=86400",
                        "X-TTS-Engine": "edge-tts"
                    }
                )
        except Exception as e:
            # edge-tts failed or timed out -> activate 10-minute circuit breaker
            print(f"[TTS] edge-tts error: {e}. Falling back to gTTS (cooldown 10m).")
            _edge_tts_cooldown_until = time.time() + 600.0

    # 2. Automatic Free Backup: gTTS (instant when edge-tts is in cooldown)
    try:
        from gtts import gTTS

        def _generate_gtts(txt: str, lang: str):
            b = io.BytesIO()
            tts = gTTS(text=txt, lang=lang if lang in ("ur", "en", "hi") else "ur")
            tts.write_to_fp(b)
            return b.getvalue()

        audio_data = await asyncio.to_thread(_generate_gtts, clean_text, req.language or "ur")
        if audio_data and len(audio_data) > 500:
            print(f"[TTS] Fallback generated {len(audio_data)} bytes via gTTS")
            return Response(
                content=audio_data,
                media_type="audio/mpeg",
                headers={
                    "Cache-Control": "public, max-age=86400",
                    "X-TTS-Engine": "gtts"
                }
            )
    except Exception as e:
        pass

    raise HTTPException(status_code=503, detail="TTS service unavailable.")


@app.post("/chat")
def chat_interview(req: ChatRequest):
    session = interview_sessions.get(req.session_id)
    if not session:
        return {"error": "انٹرویو سیشن ختم ہو چکا ہے۔ براہ کرم نیا انٹرویو شروع کریں۔"}

    user_msg = req.user_message.strip()
    if not user_msg:
        return {"error": "براہ کرم اپنا جواب لکھیں یا بولیں۔"}

    session["messages"].append({"role": "user", "content": user_msg})
    session["updated_at"] = time.time()

    sys_content = session["system_prompt"]
    is_urdu = session.get("language") == "ur"
    if is_urdu:
        sys_content += (
            "\nREMINDER: Reply strictly in natural Pakistani Urdu script (اردو). "
            "Keep technical terms in English. Do NOT repeat the candidate's name. "
            "Keep to 2 complete sentences: short acknowledgment + ONE crisp question ending with '؟'. Never cut off mid-sentence."
        )
    recent_context = [{"role": "system", "content": sys_content}] + session["messages"][-10:]

    tokens_limit = 500 if is_urdu else 110
    ai_reply, used_model, error = call_cloudflare_ai(
        recent_context,
        max_tokens=tokens_limit,
        temperature=0.5,
        language="ur" if is_urdu else "en"
    )
    if error:
        session["messages"].pop()
        return {"error": error}

    session["messages"].append({"role": "assistant", "content": ai_reply})
    turn_count = sum(1 for m in session["messages"] if m["role"] == "user")

    return {
        "ai_message": ai_reply,
        "turn_count": turn_count,
        "model": used_model
    }


def parse_score_json(raw_text: str):
    cleaned = re.sub(r"```json|```", "", raw_text, flags=re.IGNORECASE).strip()
    match = re.search(r"\{.*\}", cleaned, re.DOTALL)
    if match:
        cleaned = match.group(0)
    data = json.loads(cleaned)
    for key in ("score", "technical_score", "communication_score"):
        val = int(round(float(data.get(key, 0))))
        data[key] = max(0, min(100, val))
    return data


@app.post("/end-interview")
def end_interview(req: EndRequest, request: Request, response: FastAPIResponse):
    session = interview_sessions.get(req.session_id)
    if not session:
        return {"error": "سیشن نہیں ملا۔"}

    conversation = list(session["messages"])
    user_answers = [m for m in conversation if m["role"] == "user"]

    interview_sessions.pop(req.session_id, None)

    if len(user_answers) == 0:
        report = {
            "score": 0,
            "technical_score": 0,
            "communication_score": 0,
            "verdict": "Incomplete",
            "summary": "No answers were submitted. Complete at least 2 to 3 role-specific questions to receive an accurate scorecard.",
            "strengths": ["Initiated a practice session"],
            "improvements": ["Answer the interviewer's questions before concluding the session"],
        }
    elif len(user_answers) == 1:
        report = {
            "score": 10,
            "technical_score": 0,
            "communication_score": 25,
            "verdict": "Not Ready",
            "summary": "Only the name introduction was completed before ending the session. Answer several domain questions for a full assessment.",
            "strengths": ["Provided a clear introduction"],
            "improvements": ["Continue past the greeting and answer domain-specific questions for your target role"],
        }
    else:
        transcript_text = "\n".join(
            f"{'Interviewer' if m['role'] == 'assistant' else 'Candidate'}: {m['content']}"
            for m in conversation
        )

        is_urdu_session = session.get("language") == "ur"
        urdu_eval_instruction = ""
        if is_urdu_session:
            urdu_eval_instruction = (
                "\nLANGUAGE REQUIREMENT:\n"
                "The interview was conducted in Urdu. Write the 'verdict', 'summary', 'strengths', and 'improvements' "
                "in clear, polite, and natural Urdu script (اردو). Keep the JSON keys strictly in English ('score', 'technical_score', 'communication_score', 'verdict', 'summary', 'strengths', 'improvements').\n"
            )

        eval_prompt = f"""
You are a strict senior hiring evaluator grading a '{session['experience_level']} {session['job_role']}' interview.

STRICT GRADING RUBRIC (DO NOT INFLATE SCORES, DO NOT DEFAULT TO 70):
- 0 to 20: Wrong, off-topic, nonsense, single-word, or "I don't know" answers to domain questions.
- 21 to 45: Major factual errors or missed the core principle of the question.
- 46 to 65: Partial/surface understanding with clear gaps or weak explanation.
- 66 to 82: Accurate, clear, practical answers with minor gaps.
- 83 to 100: Precise, authoritative, accurate answers with strong domain reasoning.

IMPORTANT:
- Candidate answers may come from voice-to-text transcription; ignore minor phonetic spelling typos in names or words, and grade strictly on actual meaning and domain accuracy.
- Do not award high domain marks just for giving a name.
- If the candidate answered role questions incorrectly, technical_score MUST be between 0 and 25, and overall score MUST be below 35.
{urdu_eval_instruction}
TRANSCRIPT:
{transcript_text}

Respond with ONLY a valid JSON object matching this exact schema:
{{
  "score": <integer from 0 to 100>,
  "technical_score": <integer from 0 to 100>,
  "communication_score": <integer from 0 to 100>,
  "verdict": "<Verdict text: Strong Hire | Hire | Needs Improvement | Not Ready (or Urdu translation if Urdu session)>",
  "summary": "<2-3 direct, honest sentences summarizing accuracy and clarity>",
  "strengths": ["<real observed strength>"],
  "improvements": ["<exact mistake or gap observed 1>", "<exact gap 2>"]
}}
"""

        eval_messages = [
            {"role": "system", "content": "You are a strict, honest hiring evaluator across all industries. Output strictly valid JSON only."},
            {"role": "user", "content": eval_prompt}
        ]

        eval_tokens = 950 if is_urdu_session else 480
        raw_reply, _, error = call_cloudflare_ai(
            eval_messages,
            max_tokens=eval_tokens,
            temperature=0.1,
            language="ur" if is_urdu_session else "en"
        )
        if error:
            return {"error": error}

        report = None
        try:
            report = parse_score_json(raw_reply)
        except Exception:
            fix_messages = [
                {"role": "system", "content": "Convert the text into strictly valid JSON only. No extra words."},
                {"role": "user", "content": f"Fix this into valid JSON with integer keys score, technical_score, communication_score, string verdict, string summary, array strengths, array improvements:\n{raw_reply}"}
            ]
            retry_reply, _, retry_err = call_cloudflare_ai(fix_messages, max_tokens=420, temperature=0.0)
            if not retry_err and retry_reply:
                try:
                    report = parse_score_json(retry_reply)
                except Exception:
                    report = None

        if not report:
            report = {
                "score": 0,
                "technical_score": 0,
                "communication_score": 0,
                "verdict": "Evaluation Error",
                "summary": "The evaluator could not format the score cleanly for this transcript. Please try another short round.",
                "strengths": ["Completed the session"],
                "improvements": ["Provide clearer, complete sentences for each question"]
            }

    report["transcript"] = conversation

    # --- Option B: Locked scorecard for guests, full report for logged-in ---
    db = get_db_session()
    try:
        user = get_current_user_optional(request, db)

        if user:
            # Logged-in user: save to interviews table, return full report
            record = InterviewRecord(
                user_id=user.id,
                job_role=session.get("job_role", "Unknown"),
                experience_level=session.get("experience_level", "Mid-Level"),
                score=report.get("score", 0),
                technical_score=report.get("technical_score", 0),
                communication_score=report.get("communication_score", 0),
                verdict=report.get("verdict", "Completed"),
                summary=report.get("summary", ""),
                strengths_json=json.dumps(report.get("strengths", [])),
                improvements_json=json.dumps(report.get("improvements", [])),
                transcript_json=json.dumps(conversation),
            )
            db.add(record)
            # Update daily usage counter
            today = _today_utc()
            if user.last_interview_date != today:
                user.daily_interviews_used = 1
                user.last_interview_date = today
            else:
                user.daily_interviews_used += 1
            db.commit()

            report["locked"] = False
            return report
        else:
            # Guest user: save to pending_interviews, return locked preview
            claim_token = secrets.token_urlsafe(48)
            pending = PendingInterview(
                claim_token=claim_token,
                job_role=session.get("job_role", "Unknown"),
                experience_level=session.get("experience_level", "Mid-Level"),
                score=report.get("score", 0),
                technical_score=report.get("technical_score", 0),
                communication_score=report.get("communication_score", 0),
                verdict=report.get("verdict", "Completed"),
                summary=report.get("summary", ""),
                strengths_json=json.dumps(report.get("strengths", [])),
                improvements_json=json.dumps(report.get("improvements", [])),
                transcript_json=json.dumps(conversation),
            )
            db.add(pending)
            db.commit()

            # Set guest trial cookie so they can't take another free session
            response.set_cookie(
                key="ic_guest_trial",
                value="used",
                httponly=True,
                samesite="lax",
                max_age=90 * 86400,  # 90 days
                path="/",
            )

            # Return locked scorecard: NEVER send real score/summary/strengths/improvements
            question_count = sum(1 for m in conversation if m.get("role") == "user")
            return {
                "locked": True,
                "claim_token": claim_token,
                "verdict_hint": "Evaluation Ready",
                "question_count": question_count,
                "message": "Alex has completed your 0–100 evaluation. Create a free account or log in to unlock your full scorecard, exact mistake breakdown, and transcript.",
            }
    finally:
        db.close()


@app.post("/reset-session/{session_id}")
def reset_session(session_id: str):
    interview_sessions.pop(session_id, None)
    return {"status": "deleted"}