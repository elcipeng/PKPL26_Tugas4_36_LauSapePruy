from datetime import datetime

from django.core.cache import cache
from django.http import HttpResponse

_RATE_LIMIT_WINDOW = 60
_RATE_LIMIT_MAX = 10


class RateLimitMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path == '/accounts/login/' and request.method == 'POST':
            ip = _get_client_ip(request)
            cache_key = f'rl_{ip}'
            now = datetime.now().timestamp()
            cutoff = now - _RATE_LIMIT_WINDOW
            attempts = cache.get(cache_key, [])
            attempts = [t for t in attempts if t > cutoff]
            if len(attempts) >= _RATE_LIMIT_MAX:
                return HttpResponse('Too many requests.', status=429)
            attempts.append(now)
            cache.set(cache_key, attempts, _RATE_LIMIT_WINDOW)
        return self.get_response(request)


class SecurityHeadersMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response['Content-Security-Policy'] = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.tailwindcss.com 'unsafe-inline' 'unsafe-eval'; "
            "style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data:;"
        )
        response['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        return response


def _get_client_ip(request):
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        return x_forwarded_for.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR')
