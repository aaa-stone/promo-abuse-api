"""
Promo Abuse Prevention API
Scores a promo redemption attempt for abuse risk so merchants can
allow, review, or block it. Defensive use only: it detects abuse,
it does not create accounts or redeem promos.
"""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, Header, HTTPException
import os
from pydantic import BaseModel, EmailStr
import re
import time
try:
    import dns.resolver
except Exception:
    dns = None
try:
    import httpx
except Exception:
    httpx = None

app = FastAPI(title="Promo Abuse Prevention API", version="0.1.0")

DISPOSABLE = {"mailinator.com","tempmail.com","guerrillamail.com","10minutemail.com","yopmail.com"}
_DISPOSABLE_URL = "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf"
_disposable_cache = {"domains": set(DISPOSABLE), "fetched_at": 0.0}

def disposable_domains():
    now = time.time()
    if httpx is not None and now - _disposable_cache["fetched_at"] >= 86400:
        try:
            resp = httpx.get(_DISPOSABLE_URL, timeout=5.0)
            resp.raise_for_status()
            domains = {line.strip().lower() for line in resp.text.splitlines() if line.strip() and not line.strip().startswith("#")}
            if domains:
                _disposable_cache["domains"] = domains | set(DISPOSABLE)
        except Exception:
            pass
        _disposable_cache["fetched_at"] = now
    return _disposable_cache["domains"]

def has_mx(domain):
    if not domain:
        return False
    if dns is None:
        return True
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=3.0)
        return len(answers) > 0
    except Exception:
        return False

# In-memory demo store. Production: use Redis/Postgres.
events = defaultdict(list)  # key -> [timestamps]

class Check(BaseModel):
    email: str
    ip: str | None = None
    device_id: str | None = None
    payment_fingerprint: str | None = None
    promo_code: str
    account_age_days: int | None = None

def recent(key: str, minutes: int) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    events[key] = [t for t in events[key] if t > cutoff]
    return len(events[key])

@app.get("/")
def root():
    return {"service": "promo-abuse-prevention", "status": "ok"}

@app.post("/check")
def check(c: Check, x_api_key: str | None = Header(default=None), x_rapidapi_proxy_secret: str | None = Header(default=None)):
    # If API_KEYS / RAPIDAPI_PROXY_SECRET are set in deployment, require a match.
    allowed = {k.strip() for k in os.getenv("API_KEYS", "").split(",") if k.strip()}
    secret = os.getenv("RAPIDAPI_PROXY_SECRET", "")
    if allowed or secret:
        if not ((x_api_key and x_api_key in allowed) or (secret and x_rapidapi_proxy_secret == secret)):
            raise HTTPException(status_code=401, detail="invalid or missing API key")
    score, reasons = 0, []
    email = c.email.lower().strip()
    domain = email.split("@")[-1] if "@" in email else ""
    mx_ok = has_mx(domain)
    if domain in disposable_domains():
        score += 40; reasons.append("disposable_email_domain")
    if not mx_ok:
        score += 35; reasons.append("no_mx_record_fake_domain")
    if re.search(r"\+\d+@", email):
        score += 15; reasons.append("plus_addressing_variant")
    if c.account_age_days is not None and c.account_age_days < 1:
        score += 20; reasons.append("brand_new_account")
    now = datetime.now(timezone.utc)
    for label, key, limit, pts in [
        ("email_velocity", f"email:{email}", 3, 25),
        ("ip_velocity", f"ip:{c.ip}", 5, 30),
        ("device_velocity", f"device:{c.device_id}", 3, 35),
        ("payment_velocity", f"pay:{c.payment_fingerprint}", 2, 40),
        ("promo_velocity", f"promo:{c.promo_code}:{c.ip}", 5, 20),
    ]:
        if key.split(":",1)[1] in ("None",""):
            continue
        if recent(key, 60) >= limit:
            score += pts; reasons.append(label)
        events[key].append(now)
    score = min(score, 100)
    decision = "block" if score >= 70 else "review" if score >= 40 else "allow"
    return {"score": score, "decision": decision, "reasons": reasons, "domain": domain, "has_mx": mx_ok}
