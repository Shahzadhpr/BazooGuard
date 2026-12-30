# Secure sample: server-side initData validation, secret webhook path,
# admin guard, CSP/security headers, rate limit, gateway payment verify.
import hashlib
import hmac
import os
import time
from urllib.parse import parse_qsl

from flask import Flask, abort, request

app = Flask(__name__)
BOT_TOKEN = os.environ["BOT_TOKEN"]
WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"]
ADMIN_IDS = {int(x) for x in os.environ.get("ADMIN_IDS", "").split(",") if x}
rate_limit_store: dict[str, list[float]] = {}


def validate_init_data(init_data: str, max_age: int = 3600) -> dict:
    pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    received = pairs.pop("hash", "")
    check = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    secret = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    expected = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, received):
        abort(401)
    if time.time() - int(pairs.get("auth_date", 0)) > max_age:
        abort(401)
    return pairs


def rate_limit(key: str, limit: int = 30, window: int = 60) -> None:
    now = time.time()
    hits = [t for t in rate_limit_store.get(key, []) if now - t < window]
    if len(hits) >= limit:
        abort(429)
    rate_limit_store[key] = hits + [now]


@app.route("/webhook/<secret>", methods=["POST"])
def webhook(secret: str):
    if not hmac.compare_digest(secret, WEBHOOK_SECRET):
        abort(404)
    return {"ok": True}


@app.route("/api/profile", methods=["POST"])
def profile():
    data = validate_init_data(request.headers.get("X-Init-Data", ""))
    return {"user": data.get("user")}


@app.route("/admin/users")
def admin_users():
    data = validate_init_data(request.headers.get("X-Init-Data", ""))
    import json

    user_id = json.loads(data["user"])["id"]
    if user_id not in ADMIN_IDS:
        abort(403)
    return {"users": []}


@app.route("/api/payment/callback", methods=["POST"])
def payment_callback():
    rate_limit(request.remote_addr or "unknown")
    authority = request.json["authority"]
    result = gateway_verify(authority)  # server-side verify with the gateway
    return {"activated": bool(result)}


def gateway_verify(authority: str) -> bool:
    raise NotImplementedError


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Access-Control-Allow-Origin"] = "https://miniapp.example"
    return response
