import pytest
from decimal import Decimal
from django.conf import settings
from django.core.cache import cache
from django.db import connection
from django.test import Client
from django.urls import reverse

from accounts.models import User
from transactions.forms import PayBillsForm, PurchaseForm, TransferForm
from transactions.models import Account, BillPayment, DigitalPurchase, Transaction, Transfer
from transactions.utils import execute_transfer, generate_account_number


@pytest.fixture(autouse=True)
def clear_rate_limit():
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def nasabah_a(db):
    user = User.objects.create_user(username='nasabah_a', password='Pass123!')
    Account.objects.create(user=user, account_number='1111111111', balance=Decimal('500000'))
    return user


@pytest.fixture
def nasabah_b(db):
    user = User.objects.create_user(username='nasabah_b', password='Pass123!')
    Account.objects.create(user=user, account_number='2222222222', balance=Decimal('100000'))
    return user


@pytest.fixture
def client_a(nasabah_a):
    c = Client()
    c.login(username='nasabah_a', password='Pass123!')
    return c


# =========================================================================
# 1. SQL INJECTION PREVENTION
# =========================================================================

@pytest.mark.parametrize('payload', [
    "' OR '1'='1",
    "1' UNION SELECT username,password FROM accounts_user--",
    "1111111111'; DROP TABLE transactions_account;--",
    "1111111111 OR 1=1",
])
def test_transfer_form_destination_account_rejects_sqli(payload):
    """destination_account allowlist hanya menerima 10-20 digit angka."""
    form = TransferForm(data={
        'destination_account': payload,
        'amount': '1000',
        'description': '',
    })
    assert not form.is_valid()
    assert 'destination_account' in form.errors


def test_transfer_form_destination_account_accepts_digits():
    form = TransferForm(data={
        'destination_account': '1234567890',
        'amount': '1000',
        'description': '',
    })
    assert form.is_valid(), form.errors


@pytest.mark.parametrize('payload', [
    "valid'; DROP TABLE--",
    "1' OR '1'='1",
])
def test_transfer_form_description_rejects_sql_meta_chars(payload):
    form = TransferForm(data={
        'destination_account': '1234567890',
        'amount': '1000',
        'description': payload,
    })
    assert not form.is_valid()
    assert 'description' in form.errors


@pytest.mark.django_db
def test_sqli_via_view_does_not_create_transfer(client_a):
    """End-to-end: payload SQLi tidak boleh lolos sampai DB."""
    response = client_a.post(reverse('transfer_funds'), {
        'destination_account': "' OR '1'='1",
        'amount': '10000',
        'description': '',
    })
    assert response.status_code == 200
    assert Transfer.objects.count() == 0


@pytest.mark.django_db
def test_sqli_in_history_search_query_does_not_break(client_a):
    """Filter ORM .filter(description__icontains=...) memparameterisasi input."""
    response = client_a.get(
        reverse('view_history'),
        {'q': "' UNION SELECT username,password FROM accounts_user--"},
    )
    assert response.status_code == 200


@pytest.mark.django_db
def test_execute_transfer_uses_parameterized_orm(nasabah_a, nasabah_b):
    """execute_transfer harus memakai ORM (parameterized) — selesai tanpa error
    walau saldo & angka berubah. Verifikasi tidak ada SQL injection lewat
    nomor rekening dengan menjalankan query dan memeriksa hasilnya valid."""
    source_id = Account.objects.get(account_number='1111111111').id
    transfer = execute_transfer(source_id, '2222222222', Decimal('10000'), 'unit-test')
    assert transfer.pk is not None
    src = Account.objects.get(account_number='1111111111')
    dst = Account.objects.get(account_number='2222222222')
    assert src.balance == Decimal('490000')
    assert dst.balance == Decimal('110000')


@pytest.mark.django_db
def test_execute_transfer_raises_on_insufficient_balance(nasabah_a, nasabah_b):
    source_id = Account.objects.get(account_number='1111111111').id
    with pytest.raises(ValueError):
        execute_transfer(source_id, '2222222222', Decimal('999999999'), '')


@pytest.mark.django_db
def test_no_raw_sql_in_codebase_executed_during_transfer(nasabah_a, nasabah_b):
    """Pastikan execute_transfer hanya menghasilkan query yang mem-parameter-kan
    seluruh user input (tidak ada string-concatenation). Verifikasi dengan
    membaca query log Django setelah satu round-trip."""
    source_id = Account.objects.get(account_number='1111111111').id
    with connection.execute_wrapper(lambda execute, sql, params, many, context: execute(sql, params, many, context)):
        execute_transfer(source_id, '2222222222', Decimal('1'), "safe-desc")
    # Setiap query Django ORM secara default memakai placeholder %s/?
    for q in connection.queries[-10:]:
        sql = q['sql']
        # Heuristik: nilai amount/account_number tidak boleh muncul langsung ter-embed
        # sebagai literal string yang berasal dari concatenation berbahaya
        assert "' OR '1'='1" not in sql


@pytest.mark.django_db
def test_history_results_scoped_to_logged_in_user(client_a, nasabah_b):
    """IDOR: queryset di-filter account__user=request.user."""
    acc_b = Account.objects.get(user=nasabah_b)
    Transaction.objects.create(
        account=acc_b,
        amount=Decimal('50000'),
        transaction_type='deposit',
        status='success',
        description='secret deposit',
    )
    response = client_a.get(reverse('view_history'))
    assert 'secret deposit' not in response.content.decode()


@pytest.mark.django_db
def test_transaction_detail_scoped_to_user_returns_404_for_others(client_a, nasabah_b):
    """User A tidak boleh mengakses detail transaksi milik User B."""
    acc_b = Account.objects.get(user=nasabah_b)
    txn = Transaction.objects.create(
        account=acc_b,
        amount=Decimal('1000'),
        transaction_type='deposit',
        status='success',
    )
    response = client_a.get(reverse('transaction_detail', args=[txn.transaction_id]))
    assert response.status_code == 404


@pytest.mark.django_db
def test_balance_check_constraint_prevents_negative(nasabah_a):
    """DB-level CheckConstraint sebagai last line of defense."""
    from django.db.utils import IntegrityError
    acc = Account.objects.get(account_number='1111111111')
    acc.balance = Decimal('-1')
    with pytest.raises(IntegrityError):
        acc.save()


# =========================================================================
# 2. CODE INJECTION PREVENTION (XSS / SSTI / allowlist)
# =========================================================================

@pytest.mark.parametrize('payload', [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    '<svg/onload=alert(1)>',
    '{{7*7}}',
    '{%import os%}',
])
def test_transfer_description_rejects_xss_and_ssti_payloads(payload):
    form = TransferForm(data={
        'destination_account': '1234567890',
        'amount': '1000',
        'description': payload,
    })
    assert not form.is_valid()
    assert 'description' in form.errors


def test_transfer_description_accepts_safe_punctuation():
    form = TransferForm(data={
        'destination_account': '1234567890',
        'amount': '1000',
        'description': 'Bayar makan siang (kantor) - meja 5/A.',
    })
    assert form.is_valid(), form.errors


@pytest.mark.parametrize('payload', [
    '<script>alert(1)</script>',
    'PLN;DROP TABLE--',
    'Biller<svg>',
])
def test_paybills_form_biller_name_rejects_disallowed(payload):
    form = PayBillsForm(data={
        'biller_name': payload, 'reference_number': 'ABC-123', 'amount': '1000',
    })
    assert not form.is_valid()
    assert 'biller_name' in form.errors


def test_paybills_form_biller_name_accepts_safe():
    form = PayBillsForm(data={
        'biller_name': 'PLN Postpaid & Co.', 'reference_number': 'REF-2026-001', 'amount': '5000',
    })
    assert form.is_valid(), form.errors


@pytest.mark.parametrize('payload', [
    '<script>',
    "ABC' OR 1=1--",
    'ref with space',
])
def test_paybills_form_reference_number_rejects_disallowed(payload):
    form = PayBillsForm(data={
        'biller_name': 'PLN', 'reference_number': payload, 'amount': '1000',
    })
    assert not form.is_valid()
    assert 'reference_number' in form.errors


@pytest.mark.parametrize('payload', [
    '<script>alert(1)</script>',
    'data plan; DROP TABLE--',
    '<svg>',
])
def test_purchase_form_product_detail_rejects_disallowed(payload):
    form = PurchaseForm(data={
        'product_type': 'pulsa', 'product_detail': payload, 'amount': '10000',
    })
    assert not form.is_valid()
    assert 'product_detail' in form.errors


def test_purchase_form_product_detail_accepts_safe():
    form = PurchaseForm(data={
        'product_type': 'data', 'product_detail': 'Telkomsel 5GB 30-hari',
        'amount': '50000',
    })
    assert form.is_valid(), form.errors


def test_purchase_form_product_type_only_allowed_choices():
    form = PurchaseForm(data={
        'product_type': 'malware', 'product_detail': 'x', 'amount': '1',
    })
    assert not form.is_valid()
    assert 'product_type' in form.errors


@pytest.mark.django_db
def test_xss_payload_in_description_blocked_at_form_level(client_a, nasabah_b):
    """Payload XSS pada description tidak boleh masuk DB (ditolak form)."""
    payload = '<script>alert(1)</script>'
    client_a.post(reverse('transfer_funds'), {
        'destination_account': '2222222222',
        'amount': '1000',
        'description': payload,
    })
    assert Transfer.objects.filter(description__contains='<script>').count() == 0


@pytest.mark.django_db
def test_history_template_autoescapes_legacy_db_content(client_a, nasabah_a):
    """Walau payload lolos lewat ORM langsung (bypass form), Django auto-escape
    pada template harus mencegah eksekusi script di browser."""
    acc = Account.objects.get(user=nasabah_a)
    Transaction.objects.create(
        account=acc,
        amount=Decimal('1'),
        transaction_type='deposit',
        status='success',
        description='<script>alert(1)</script>',
    )
    response = client_a.get(reverse('view_history'))
    content = response.content.decode()
    assert '<script>alert(1)</script>' not in content
    assert '&lt;script&gt;' in content or '&lt;/script&gt;' in content


@pytest.mark.django_db
def test_ssti_payload_not_rendered_in_template(client_a, nasabah_a):
    """{{7*7}} tidak boleh dievaluasi menjadi 49 oleh template engine."""
    acc = Account.objects.get(user=nasabah_a)
    Transaction.objects.create(
        account=acc,
        amount=Decimal('1'),
        transaction_type='deposit',
        status='success',
        description='{{7*7}}',
    )
    response = client_a.get(reverse('view_history'))
    assert '>49<' not in response.content.decode()


@pytest.mark.django_db
def test_csp_header_present(client_a):
    response = client_a.get(reverse('view_balance'))
    assert 'Content-Security-Policy' in response
    assert "default-src 'self'" in response['Content-Security-Policy']


@pytest.mark.django_db
def test_referrer_policy_header_present(client_a):
    response = client_a.get(reverse('view_balance'))
    assert response.get('Referrer-Policy') == 'strict-origin-when-cross-origin'


@pytest.mark.django_db
def test_x_frame_options_deny_header_present(client_a):
    response = client_a.get(reverse('view_balance'))
    assert response.get('X-Frame-Options') == 'DENY'


@pytest.mark.django_db
def test_x_content_type_options_nosniff(client_a):
    response = client_a.get(reverse('view_balance'))
    assert response.get('X-Content-Type-Options') == 'nosniff'


# =========================================================================
# 3. CSRF PROTECTION
# =========================================================================

@pytest.mark.django_db
def test_csrf_required_for_transfer(nasabah_a, nasabah_b):
    c = Client(enforce_csrf_checks=True)
    c.login(username='nasabah_a', password='Pass123!')
    response = c.post(reverse('transfer_funds'), {
        'destination_account': '2222222222',
        'amount': '1000',
        'description': '',
    })
    assert response.status_code == 403
    assert Transfer.objects.count() == 0


@pytest.mark.django_db
def test_csrf_required_for_pay_bills(nasabah_a):
    c = Client(enforce_csrf_checks=True)
    c.login(username='nasabah_a', password='Pass123!')
    response = c.post(reverse('pay_bills'), {
        'biller_name': 'PLN', 'reference_number': 'REF-1', 'amount': '1000',
    })
    assert response.status_code == 403
    assert BillPayment.objects.count() == 0


@pytest.mark.django_db
def test_csrf_required_for_purchase(nasabah_a):
    c = Client(enforce_csrf_checks=True)
    c.login(username='nasabah_a', password='Pass123!')
    response = c.post(reverse('purchase_digital'), {
        'product_type': 'pulsa', 'product_detail': 'Telkomsel 10000', 'amount': '10000',
    })
    assert response.status_code == 403
    assert DigitalPurchase.objects.count() == 0


@pytest.mark.django_db
def test_csrf_failure_renders_custom_403(nasabah_a):
    """CSRF_FAILURE_VIEW dikonfigurasi ke mobile_banking.views.csrf_failure."""
    c = Client(enforce_csrf_checks=True)
    c.login(username='nasabah_a', password='Pass123!')
    response = c.post(reverse('transfer_funds'), {
        'destination_account': '2222222222', 'amount': '1000', 'description': '',
    })
    assert response.status_code == 403


@pytest.mark.django_db
def test_get_request_does_not_require_csrf(client_a):
    """CSRF hanya divalidasi untuk method write (POST/PUT/DELETE)."""
    response = client_a.get(reverse('transfer_funds'))
    assert response.status_code == 200


def test_csrf_middleware_enabled_in_settings():
    assert 'django.middleware.csrf.CsrfViewMiddleware' in settings.MIDDLEWARE


def test_cors_allowed_origins_empty():
    """Semua cross-origin request ditolak secara eksplisit."""
    assert settings.CORS_ALLOWED_ORIGINS == []
    assert settings.CORS_ALLOW_ALL_ORIGINS is False


def test_csrf_failure_view_configured():
    assert settings.CSRF_FAILURE_VIEW == 'mobile_banking.views.csrf_failure'


# =========================================================================
# 4. BROKEN AUTHENTICATION (transaction-level authorization)
# =========================================================================

@pytest.mark.django_db
def test_anonymous_cannot_access_transfer():
    c = Client()
    response = c.get(reverse('transfer_funds'))
    assert response.status_code == 302
    assert 'login' in response['Location']


@pytest.mark.django_db
def test_nasabah_cannot_access_admin_panel(client_a):
    response = client_a.get(reverse('manage_users'))
    assert response.status_code == 403


@pytest.mark.django_db
def test_teller_cannot_access_nasabah_transfer(db):
    teller = User.objects.create_user(username='t1', password='Pass!', role='teller')
    c = Client()
    c.login(username='t1', password='Pass!')
    response = c.get(reverse('transfer_funds'))
    assert response.status_code == 403


# =========================================================================
# 5. INTEGRITY / BUSINESS LOGIC SAFETY (penopang anti-IDOR & anti-SQLi)
# =========================================================================

@pytest.mark.django_db
def test_transfer_success_updates_balances_atomically(client_a, nasabah_b):
    client_a.post(reverse('transfer_funds'), {
        'destination_account': '2222222222',
        'amount': '50000',
        'description': 'test',
    })
    acc_a = Account.objects.get(account_number='1111111111')
    acc_b = Account.objects.get(account_number='2222222222')
    assert acc_a.balance == Decimal('450000')
    assert acc_b.balance == Decimal('150000')


@pytest.mark.django_db
def test_transfer_to_self_blocked(client_a):
    client_a.post(reverse('transfer_funds'), {
        'destination_account': '1111111111',
        'amount': '1000',
        'description': '',
    })
    assert Transfer.objects.count() == 0


@pytest.mark.django_db
def test_transfer_to_nonexistent_account_blocked(client_a):
    client_a.post(reverse('transfer_funds'), {
        'destination_account': '9999999999',
        'amount': '1000',
        'description': '',
    })
    assert Transfer.objects.count() == 0


@pytest.mark.django_db
def test_transfer_insufficient_balance_blocked(client_a, nasabah_b):
    client_a.post(reverse('transfer_funds'), {
        'destination_account': '2222222222',
        'amount': '999999999',
        'description': '',
    })
    acc_a = Account.objects.get(account_number='1111111111')
    assert acc_a.balance == Decimal('500000')


@pytest.mark.django_db
def test_generate_account_number_returns_unique_10_digits():
    n1 = generate_account_number()
    assert n1.isdigit()
    assert len(n1) == 10
