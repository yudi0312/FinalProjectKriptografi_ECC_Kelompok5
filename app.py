"""Serve ECCVote on the local loopback interface."""

from hmac import compare_digest
from secrets import token_urlsafe
from uuid import UUID

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from election_service import ElectionConflict, ElectionInputError, ElectionService, run_lab

HOST = "127.0.0.1:5000"
ORIGIN = f"http://{HOST}"


def create_app(service=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 8 * 1024
    election = service if service is not None else ElectionService()
    csrf_token = token_urlsafe(32)

    def error(code, message, status):
        return jsonify(error={"code": code, "message": message}), status

    @app.before_request
    def check_request():
        if request.host != HOST:
            return error("HOST", "Akses hanya melalui alamat loopback aplikasi.", 403)
        if request.method == "POST":
            received = request.headers.get("X-CSRF-Token", "")
            if request.headers.get("Origin") != ORIGIN or not compare_digest(received.encode(), csrf_token.encode()):
                return error("ORIGIN", "Permintaan berasal dari halaman yang tidak sah.", 403)
            if request.mimetype != "application/json":
                return error("MEDIA_TYPE", "Gunakan application/json.", 415)

    @app.after_request
    def response_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(HTTPException)
    def handle_http(exc):
        response, status = error(
            "HTTP_ERROR", "Permintaan tidak dapat diproses." if exc.code < 500 else "Terjadi kesalahan internal.", exc.code
        )
        original = exc.get_response()
        if "Allow" in original.headers:
            response.headers["Allow"] = original.headers["Allow"]
        return response, status

    @app.errorhandler(ElectionConflict)
    def handle_conflict(exc):
        return error("STATE_CONFLICT", str(exc), 409)

    @app.errorhandler(ElectionInputError)
    def handle_value(exc):
        return error("INVALID_INPUT", str(exc), 400)

    def body(required=(), optional=()):
        data = request.get_json()
        if not isinstance(data, dict) or not set(required) <= data.keys() or data.keys() - set(required + optional):
            raise ElectionInputError("Struktur permintaan tidak valid.")
        if "election_id" in data:
            value = data["election_id"]
            if value is not None or request.endpoint != "demo":
                try:
                    if not isinstance(value, str) or str(UUID(value)) != value:
                        raise ValueError
                except ValueError:
                    raise ElectionInputError("ID pemilihan harus berupa UUID.") from None
        if "revision" in data and (type(data["revision"]) is not int or data["revision"] < 0):
            raise ElectionInputError("Revisi tidak valid.")
        if "confirm" in data and type(data["confirm"]) is not bool:
            raise ElectionInputError("Konfirmasi harus berupa boolean.")
        return data

    @app.get("/")
    def index():
        return render_template("index.html", csrf_token=csrf_token)

    @app.get("/api/election")
    def snapshot():
        return jsonify(election.snapshot())

    @app.post("/api/election/start")
    def start():
        body()
        return jsonify(election.start()), 201

    @app.post("/api/election/votes")
    def vote():
        data = body(("election_id", "voter_id", "candidate"))
        return jsonify(election.vote(data["election_id"], data["voter_id"], data["candidate"])), 201

    @app.post("/api/election/tally")
    def tally():
        data = body(("election_id",))
        return jsonify(election.tally(data["election_id"]))

    @app.post("/api/election/reset")
    def reset():
        return jsonify(election.reset(**body(("election_id", "revision", "confirm"))))

    @app.post("/api/election/demo")
    def demo():
        return jsonify(election.demo(**body(("election_id", "revision"), ("confirm",))))

    @app.post("/api/lab")
    def lab():
        return jsonify(run_lab(body(("scenario",))["scenario"]))

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
