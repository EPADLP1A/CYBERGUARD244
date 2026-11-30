"""Middleware de seguranÃ§a: headers HTTP, rate-limiting simples e sanitizaÃ§Ã£o."""

import time
from collections import defaultdict
from flask import request, jsonify, g

# Rate limit: max 60 req/min por IP
_RATE_LIMIT = 60
_RATE_WINDOW = 60
_rate_store: dict = defaultdict(list)


def _client_ip() -> str:
    return request.headers.get('X-Forwarded-For', request.remote_addr or '0.0.0.0').split(',')[0].strip()


def check_rate_limit(app):
    """Regista before_request que rejeita IPs acima do limite."""
    @app.before_request
    def _rate_limit_check():
        ip = _client_ip()
        now = time.time()
        window_start = now - _RATE_WINDOW
        hits = [t for t in _rate_store[ip] if t > window_start]
        hits.append(now)
        _rate_store[ip] = hits
        if len(hits) > _RATE_LIMIT:
            return jsonify({'error': 'Demasiados pedidos â€” tente mais tarde'}), 429


def add_security_headers(app):
    """Regista after_request que injeta headers de seguranÃ§a."""
    @app.after_request
    def _security_headers(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://unpkg.com; "
            "style-src 'self' 'unsafe-inline' https://unpkg.com https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com https://unpkg.com;"
        )
        return response


def validate_json_content_type(app):
    """Rejeita POST /api/* sem Content-Type: application/json."""
    @app.before_request
    def _check_content_type():
        if request.method == 'POST' and request.path.startswith('/api/') \
                and not request.path.startswith('/api/analyze/file'):
            ct = request.content_type or ''
            if 'application/json' not in ct:
                return jsonify({'error': 'Content-Type deve ser application/json'}), 415
