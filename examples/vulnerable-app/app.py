# Intentionally vulnerable sample for BazooGuard tests. Do NOT deploy.
# The token below is obviously fake.
BOT_TOKEN = "7319048562:AAHk9xQ2mZpL4vR8tNwYcJdFsGaHbXeUiOo"
ADMIN_PASSWORD = "super-secret-admin-pass"

from flask import Flask, request

app = Flask(__name__)
DEBUG = True


@app.route("/webhook", methods=["POST"])
def webhook():
    update = request.json
    return {"ok": True, "update": update}


@app.route("/api/profile", methods=["POST"])
def profile():
    data = request.json
    user_id = data["user_id"]  # trusted from the client: IDOR
    return {"user_id": user_id, "balance": 1000}


@app.route("/api/payment/confirm", methods=["POST"])
def payment_confirm():
    data = request.json
    if data["payment_status"] == "paid":
        return {"activated": True}
    return {"activated": False}


@app.after_request
def cors(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    return response


if __name__ == "__main__":
    app.run(debug=True)
