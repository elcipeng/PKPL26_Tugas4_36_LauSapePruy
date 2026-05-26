import pytest
from django.conf import settings
from django.contrib.auth import SESSION_KEY
from django.core.cache import cache
from django.core.exceptions import ValidationError as DjangoValidationError
from django.contrib.auth.password_validation import validate_password
from django.test import Client
from django.urls import reverse

from accounts.forms import LoginForm, RegisterForm, UpdateProfileForm
from accounts.models import User
from admin_panel.models import AuditLog


@pytest.fixture(autouse=True)
def clear_rate_limit():
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def nasabah(db):
    return User.objects.create_user(username='testuser', password='SecurePass123!')


@pytest.fixture
def client_logged_in(nasabah):
    c = Client()
    c.login(username='testuser', password='SecurePass123!')
    return c


# =========================================================================
# 1. BROKEN AUTHENTICATION MITIGATION
# =========================================================================

@pytest.mark.django_db
def test_password_stored_as_pbkdf2_hash():
    """create_user() harus menghash password (tidak plaintext)."""
    user = User.objects.create_user(username='hashtest', password='MyPassword456!')
    assert user.password.startswith('pbkdf2_sha256')
    assert 'MyPassword456!' not in user.password


@pytest.mark.django_db
def test_login_success_redirects_to_dashboard(nasabah):
    c = Client()
    response = c.post(reverse('login'), {'username': 'testuser', 'password': 'SecurePass123!'})
    assert response.status_code == 302
    assert response['Location'] == reverse('dashboard')
    assert SESSION_KEY in c.session


@pytest.mark.django_db
def test_login_wrong_password_no_session(nasabah):
    c = Client()
    response = c.post(reverse('login'), {'username': 'testuser', 'password': 'wrongpass'})
    assert response.status_code == 200
    assert SESSION_KEY not in c.session
    assert 'Username atau password salah.' in response.content.decode()


@pytest.mark.django_db
def test_login_nonexistent_user_does_not_leak_existence():
    """Pesan error tidak membedakan user tidak ada vs password salah."""
    c = Client()
    response = c.post(reverse('login'), {'username': 'ghost', 'password': 'anything'})
    assert response.status_code == 200
    assert 'Username atau password salah.' in response.content.decode()


@pytest.mark.django_db
def test_account_lockout_after_5_failed_attempts(nasabah):
    c = Client()
    for _ in range(5):
        c.post(reverse('login'), {'username': 'testuser', 'password': 'wrong'})
    nasabah.refresh_from_db()
    assert nasabah.is_locked is True
    assert nasabah.failed_login_count >= 5


@pytest.mark.django_db
def test_locked_user_cannot_login_even_with_correct_password(nasabah):
    nasabah.is_locked = True
    nasabah.save()
    c = Client()
    response = c.post(reverse('login'), {'username': 'testuser', 'password': 'SecurePass123!'})
    assert response.status_code == 200
    assert SESSION_KEY not in c.session
    assert 'Akun terkunci' in response.content.decode()


@pytest.mark.django_db
def test_failed_login_count_resets_on_success(nasabah):
    nasabah.failed_login_count = 3
    nasabah.save()
    c = Client()
    c.post(reverse('login'), {'username': 'testuser', 'password': 'SecurePass123!'})
    nasabah.refresh_from_db()
    assert nasabah.failed_login_count == 0


@pytest.mark.django_db
def test_session_cycle_on_login_prevents_fixation(nasabah):
    """request.session.cycle_key() harus mengganti session id setelah login."""
    c = Client()
    c.get(reverse('login'))
    old_key = c.session.session_key
    c.post(reverse('login'), {'username': 'testuser', 'password': 'SecurePass123!'})
    assert c.session.session_key != old_key


@pytest.mark.django_db
def test_session_cycle_on_register_prevents_fixation():
    c = Client()
    c.get(reverse('register'))
    old_key = c.session.session_key
    c.post(reverse('register'), {
        'username': 'fresh_user',
        'email': 'fresh@example.com',
        'password1': 'StrongPass456!',
        'password2': 'StrongPass456!',
    })
    assert c.session.session_key != old_key


@pytest.mark.django_db
def test_logout_invalidates_session(client_logged_in):
    client_logged_in.post(reverse('logout'))
    response = client_logged_in.get(reverse('transfer_funds'))
    assert response.status_code == 302
    assert 'login' in response['Location']


@pytest.mark.django_db
def test_logout_get_does_not_logout(client_logged_in):
    """Logout via GET tidak boleh menghapus session (mitigasi CSRF logout)."""
    client_logged_in.get(reverse('logout'))
    assert SESSION_KEY in client_logged_in.session


@pytest.mark.django_db
def test_protected_view_redirects_when_not_authenticated():
    c = Client()
    response = c.get(reverse('dashboard'))
    assert response.status_code == 302
    assert 'login' in response['Location']


@pytest.mark.django_db
def test_rate_limit_blocks_after_10_login_attempts():
    """RateLimitMiddleware membatasi 10 request POST /accounts/login/ per 60s/IP."""
    c = Client()
    for _ in range(10):
        c.post(reverse('login'), {'username': 'ghost', 'password': 'x'})
    response = c.post(reverse('login'), {'username': 'ghost', 'password': 'x'})
    assert response.status_code == 429


@pytest.mark.django_db
def test_rate_limit_uses_xff_header():
    """Middleware harus mempertimbangkan X-Forwarded-For untuk identifikasi IP."""
    c = Client()
    for _ in range(10):
        c.post(reverse('login'), {'username': 'ghost', 'password': 'x'},
               HTTP_X_FORWARDED_FOR='1.2.3.4')
    response = c.post(reverse('login'), {'username': 'ghost', 'password': 'x'},
                      HTTP_X_FORWARDED_FOR='1.2.3.4')
    assert response.status_code == 429


@pytest.mark.django_db
def test_session_cookie_is_httponly_after_login(nasabah):
    c = Client()
    c.post(reverse('login'), {'username': 'testuser', 'password': 'SecurePass123!'})
    cookie = c.cookies.get(settings.SESSION_COOKIE_NAME)
    assert cookie is not None
    assert cookie['httponly']


def test_session_cookie_samesite_setting():
    """SAMESITE=Lax mencegah pengiriman cookie pada cross-site request."""
    assert settings.SESSION_COOKIE_SAMESITE == 'Lax'


def test_session_cookie_age_setting():
    """Session expired otomatis 30 menit (1800 detik)."""
    assert settings.SESSION_COOKIE_AGE == 1800


def test_password_validator_rejects_short_password():
    with pytest.raises(DjangoValidationError):
        validate_password('Ab1!')


def test_password_validator_rejects_common_password():
    with pytest.raises(DjangoValidationError):
        validate_password('password')


def test_password_validator_rejects_all_numeric_password():
    with pytest.raises(DjangoValidationError):
        validate_password('12345678901')


def test_password_validator_accepts_strong_password():
    validate_password('Tr0ub4dor&3Squiggle')


@pytest.mark.django_db
def test_audit_log_on_successful_login(nasabah):
    c = Client()
    c.post(reverse('login'), {'username': 'testuser', 'password': 'SecurePass123!'})
    assert AuditLog.objects.filter(actor=nasabah, action='LOGIN_SUCCESS').exists()


@pytest.mark.django_db
def test_audit_log_on_failed_login(nasabah):
    c = Client()
    c.post(reverse('login'), {'username': 'testuser', 'password': 'wrong'})
    assert AuditLog.objects.filter(actor=nasabah, action='LOGIN_FAILED').exists()


# =========================================================================
# 2. CODE INJECTION PREVENTION (auth-related forms + auto-escape)
# =========================================================================

@pytest.mark.parametrize('payload', [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    "admin' OR '1'='1",
    'user; DROP TABLE users;--',
    'user with space',
    'user@example.com',
    'user-dash',
])
def test_register_form_username_rejects_disallowed_chars(payload):
    form = RegisterForm(data={
        'username': payload,
        'password1': 'StrongPass123!',
        'password2': 'StrongPass123!',
    })
    assert not form.is_valid()
    assert 'username' in form.errors


def test_register_form_username_accepts_safe_alnum_underscore():
    form = RegisterForm(data={
        'username': 'valid_User_123',
        'password1': 'StrongPass123!',
        'password2': 'StrongPass123!',
    })
    assert form.is_valid(), form.errors


@pytest.mark.parametrize('payload', [
    '<script>alert(1)</script>',
    '"><svg onload=alert(1)>',
    'Bobby; DROP TABLE--',
    'name123',
])
def test_profile_form_first_name_rejects_disallowed_chars(payload):
    form = UpdateProfileForm(data={'email': '', 'first_name': payload, 'last_name': ''})
    assert not form.is_valid()
    assert 'first_name' in form.errors


@pytest.mark.parametrize('payload', [
    '<script>alert(1)</script>',
    'name123',
])
def test_profile_form_last_name_rejects_disallowed_chars(payload):
    form = UpdateProfileForm(data={'email': '', 'first_name': '', 'last_name': payload})
    assert not form.is_valid()
    assert 'last_name' in form.errors


def test_profile_form_accepts_valid_name():
    form = UpdateProfileForm(data={
        'email': 'a@b.com',
        'first_name': 'Justin Pratama-Dwi',
        'last_name': 'Tama',
    })
    assert form.is_valid(), form.errors


def test_profile_form_allows_blank_optional_fields():
    form = UpdateProfileForm(data={'email': '', 'first_name': '', 'last_name': ''})
    assert form.is_valid(), form.errors


@pytest.mark.django_db
def test_login_template_autoescapes_xss_in_username_input():
    """LoginForm boleh menerima username apapun (hanya gagal otentikasi);
    template tidak boleh me-render payload XSS apa adanya."""
    c = Client()
    payload = '<script>alert("xss")</script>'
    response = c.post(reverse('login'), {'username': payload, 'password': 'x'})
    content = response.content.decode()
    assert '<script>alert("xss")</script>' not in content


# =========================================================================
# 3. CSRF PROTECTION
# =========================================================================

@pytest.mark.django_db
def test_login_post_requires_csrf_token():
    c = Client(enforce_csrf_checks=True)
    response = c.post(reverse('login'), {'username': 'a', 'password': 'b'})
    assert response.status_code == 403


@pytest.mark.django_db
def test_register_post_requires_csrf_token():
    c = Client(enforce_csrf_checks=True)
    response = c.post(reverse('register'), {
        'username': 'x', 'password1': 'StrongPass123!', 'password2': 'StrongPass123!',
    })
    assert response.status_code == 403


@pytest.mark.django_db
def test_logout_post_requires_csrf_token(nasabah):
    c = Client(enforce_csrf_checks=True)
    c.login(username='testuser', password='SecurePass123!')
    response = c.post(reverse('logout'))
    assert response.status_code == 403
    assert SESSION_KEY in c.session


@pytest.mark.django_db
def test_profile_update_requires_csrf_token(nasabah):
    c = Client(enforce_csrf_checks=True)
    c.login(username='testuser', password='SecurePass123!')
    response = c.post(reverse('update_profile'), {
        'email': 'new@example.com',
        'first_name': '',
        'last_name': '',
    })
    assert response.status_code == 403
