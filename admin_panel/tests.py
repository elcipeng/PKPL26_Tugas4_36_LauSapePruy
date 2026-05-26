import pytest
from decimal import Decimal
from django.core.cache import cache
from django.test import Client
from django.urls import reverse

from accounts.decorators import role_required
from accounts.models import User
from admin_panel.forms import DepositForm, OpenAccountForm
from admin_panel.models import AuditLog
from transactions.models import Account, Transaction


@pytest.fixture(autouse=True)
def clear_rate_limit():
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def admin_user(db):
    return User.objects.create_user(username='admin', password='AdminPass!', role='admin')


@pytest.fixture
def teller_user(db):
    return User.objects.create_user(username='teller', password='TellerPass!', role='teller')


@pytest.fixture
def nasabah_user(db):
    user = User.objects.create_user(username='nasabah', password='NasabahPass!')
    Account.objects.create(user=user, account_number='3333333333', balance=Decimal('0'))
    return user


@pytest.fixture
def client_admin(admin_user):
    c = Client()
    c.login(username='admin', password='AdminPass!')
    return c


@pytest.fixture
def client_teller(teller_user):
    c = Client()
    c.login(username='teller', password='TellerPass!')
    return c


# =========================================================================
# 1. SQL INJECTION PREVENTION (admin/teller forms)
# =========================================================================

@pytest.mark.parametrize('payload', [
    "admin' OR '1'='1",
    "admin'; DROP TABLE accounts_user;--",
    "admin UNION SELECT * FROM accounts_user--",
])
def test_open_account_form_username_rejects_sqli(payload):
    form = OpenAccountForm(data={'username': payload})
    assert not form.is_valid()
    assert 'username' in form.errors


def test_open_account_form_username_accepts_valid_alnum():
    form = OpenAccountForm(data={'username': 'valid_user_1'})
    assert form.is_valid(), form.errors


@pytest.mark.parametrize('payload', [
    "1111111111' OR '1'='1",
    "1' UNION SELECT--",
    "1111111111;DROP",
])
def test_deposit_form_account_number_rejects_sqli(payload):
    form = DepositForm(data={'account_number': payload, 'amount': '1000'})
    assert not form.is_valid()
    assert 'account_number' in form.errors


def test_deposit_form_account_number_accepts_digits():
    form = DepositForm(data={'account_number': '1234567890', 'amount': '1000'})
    assert form.is_valid(), form.errors


@pytest.mark.django_db
def test_teller_deposit_view_blocks_sqli_payload(client_teller):
    """End-to-end: SQLi via POST tidak boleh membuat transaksi deposit."""
    response = client_teller.post(reverse('teller_deposit'), {
        'account_number': "1111111111' OR '1'='1",
        'amount': '100000',
    })
    assert response.status_code == 200
    assert Transaction.objects.filter(transaction_type='deposit').count() == 0


@pytest.mark.django_db
def test_teller_open_account_view_blocks_sqli_payload(client_teller):
    response = client_teller.post(reverse('teller_open_account'), {
        'username': "ghost' OR 1=1--",
    })
    assert response.status_code == 200
    assert User.objects.filter(username__contains="'").count() == 0


# =========================================================================
# 2. CODE INJECTION PREVENTION (admin/teller forms)
# =========================================================================

@pytest.mark.parametrize('payload', [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    'user name with space',
    'user@host',
])
def test_open_account_form_username_rejects_xss_and_special_chars(payload):
    form = OpenAccountForm(data={'username': payload})
    assert not form.is_valid()
    assert 'username' in form.errors


@pytest.mark.parametrize('payload', [
    '<script>',
    'abc',          # bukan hanya digit
    '12345',        # kurang dari 10 digit
    '123456789012345678901',  # lebih dari 20 digit
])
def test_deposit_form_account_number_rejects_non_digit_or_wrong_length(payload):
    form = DepositForm(data={'account_number': payload, 'amount': '1000'})
    assert not form.is_valid()
    assert 'account_number' in form.errors


@pytest.mark.django_db
def test_admin_audit_log_view_autoescapes_log_detail(client_admin, admin_user):
    """Walau detail audit log berasal dari konteks aplikasi, template Django
    auto-escape mencegah XSS reflektif dari konten DB ke browser."""
    AuditLog.objects.create(
        actor=admin_user,
        action='TEST_XSS',
        ip_address='127.0.0.1',
        detail='<script>alert(1)</script>',
    )
    response = client_admin.get(reverse('audit_log'))
    content = response.content.decode()
    assert '<script>alert(1)</script>' not in content


# =========================================================================
# 3. CSRF PROTECTION
# =========================================================================

@pytest.mark.django_db
def test_csrf_required_for_unlock_user(admin_user, nasabah_user):
    nasabah_user.is_locked = True
    nasabah_user.save()
    c = Client(enforce_csrf_checks=True)
    c.login(username='admin', password='AdminPass!')
    response = c.post(reverse('unlock_user', args=[nasabah_user.pk]))
    assert response.status_code == 403
    nasabah_user.refresh_from_db()
    assert nasabah_user.is_locked is True


@pytest.mark.django_db
def test_csrf_required_for_teller_open_account(teller_user):
    c = Client(enforce_csrf_checks=True)
    c.login(username='teller', password='TellerPass!')
    response = c.post(reverse('teller_open_account'), {'username': 'x'})
    assert response.status_code == 403


@pytest.mark.django_db
def test_csrf_required_for_teller_deposit(teller_user, nasabah_user):
    c = Client(enforce_csrf_checks=True)
    c.login(username='teller', password='TellerPass!')
    response = c.post(reverse('teller_deposit'), {
        'account_number': '3333333333', 'amount': '1000',
    })
    assert response.status_code == 403
    assert Transaction.objects.filter(transaction_type='deposit').count() == 0


# =========================================================================
# 4. BROKEN AUTHENTICATION / ROLE-BASED ACCESS
# =========================================================================

@pytest.mark.django_db
def test_role_required_decorator_rejects_wrong_role(nasabah_user):
    """Decorator @role_required harus me-raise PermissionDenied -> 403."""
    c = Client()
    c.login(username='nasabah', password='NasabahPass!')
    response = c.get(reverse('manage_users'))
    assert response.status_code == 403


@pytest.mark.django_db
def test_anonymous_user_redirected_to_login():
    c = Client()
    response = c.get(reverse('manage_users'))
    assert response.status_code == 302
    assert 'login' in response['Location']


@pytest.mark.django_db
def test_teller_cannot_access_admin_views(client_teller):
    response = client_teller.get(reverse('manage_users'))
    assert response.status_code == 403


@pytest.mark.django_db
def test_admin_cannot_access_teller_views(client_admin):
    response = client_admin.get(reverse('teller_customers'))
    assert response.status_code == 403


@pytest.mark.django_db
def test_nasabah_cannot_access_teller_views(nasabah_user):
    c = Client()
    c.login(username='nasabah', password='NasabahPass!')
    response = c.get(reverse('teller_customers'))
    assert response.status_code == 403


@pytest.mark.django_db
def test_admin_can_unlock_user(client_admin, nasabah_user):
    nasabah_user.is_locked = True
    nasabah_user.failed_login_count = 5
    nasabah_user.save()
    client_admin.post(reverse('unlock_user', args=[nasabah_user.pk]))
    nasabah_user.refresh_from_db()
    assert nasabah_user.is_locked is False
    assert nasabah_user.failed_login_count == 0


@pytest.mark.django_db
def test_unlock_user_creates_audit_log(client_admin, nasabah_user):
    nasabah_user.is_locked = True
    nasabah_user.save()
    client_admin.post(reverse('unlock_user', args=[nasabah_user.pk]))
    assert AuditLog.objects.filter(action='UNLOCK_USER').exists()


@pytest.mark.django_db
def test_unlock_user_get_does_not_unlock(client_admin, nasabah_user):
    """unlock_user_view hanya menjalankan unlock pada method POST."""
    nasabah_user.is_locked = True
    nasabah_user.save()
    client_admin.get(reverse('unlock_user', args=[nasabah_user.pk]))
    nasabah_user.refresh_from_db()
    assert nasabah_user.is_locked is True


@pytest.mark.django_db
def test_register_creates_nasabah_with_account(db):
    """Registrasi membuat user dengan role default `nasabah` + Account."""
    c = Client()
    c.post(reverse('register'), {
        'username': 'newuser',
        'email': 'new@example.com',
        'password1': 'StrongPass123!',
        'password2': 'StrongPass123!',
    })
    user = User.objects.filter(username='newuser').first()
    assert user is not None
    assert user.role == 'nasabah'
    assert Account.objects.filter(user=user).exists()


def test_role_required_decorator_is_callable():
    """Sanity test: decorator role_required mengembalikan callable."""
    @role_required('admin')
    def view(request):
        return None
    assert callable(view)
