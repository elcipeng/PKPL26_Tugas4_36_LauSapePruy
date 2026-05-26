# Laporan Unit Testing
## Mobile Banking Application — PKPL26/Kelompok 36 (LauSapePruy)

---

## 1. Pendahuluan

Laporan ini mendokumentasikan proses dan hasil unit testing yang dilakukan terhadap aplikasi Mobile Banking sebagai bagian dari Tugas 4 mata kuliah Pengantar Keamanan Perangkat Lunak. Testing difokuskan pada empat kategori ancaman keamanan yang sudah diimplementasikan pada Tugas 3, yaitu:

- **SQL Injection Prevention**
- **Code Injection Prevention** (termasuk XSS dan SSTI)
- **CSRF Protection**
- **Broken Authentication Mitigation**

---

## 2. Metodologi

### Framework dan Tools
- **pytest** versi 9.0.3 dengan plugin **pytest-django** versi 4.12.0
- **Django Test Client** untuk simulasi HTTP request ke view
- **Database pengujian**: SQLite in-memory (dibuat ulang per sesi test, tidak menyentuh database produksi)

### Pendekatan Testing
Testing dilakukan di dua level:

1. **Unit test murni** — menguji fungsi/kelas secara terisolasi tanpa database, seperti form validation (`is_valid()`), password validator, decorator, dan konfigurasi settings.
2. **Integration test ringan** — menggunakan `django.test.Client` untuk mengirim HTTP request ke view dan memverifikasi respons, status code, dan efek samping di database (jumlah transaksi, nilai field, dsb).

### Struktur File Test
| File | App | Fokus |
|------|-----|-------|
| `accounts/tests.py` | accounts | Broken Auth, Code Injection (form), CSRF (auth endpoints) |
| `transactions/tests.py` | transactions | SQL Injection, Code Injection (form & template), CSRF (transaksi) |
| `admin_panel/tests.py` | admin_panel | SQL Injection (admin form), Role-based Access, CSRF (admin endpoints) |

### Cara Menjalankan

```bash
# Aktifkan venv dahulu
venv\Scripts\activate   # Windows
# atau
source venv/bin/activate  # Linux/Mac

# Jalankan semua test
pytest

# Jalankan per file
pytest accounts/tests.py
pytest transactions/tests.py
pytest admin_panel/tests.py

# Output verbose
pytest -v
```

---

## 3. Test Cases per Kategori

### 3.1 SQL Injection Prevention

SQL injection dicegah melalui dua mekanisme utama: (1) validasi allowlist regex pada semua field yang menerima input teks bebas, dan (2) penggunaan Django ORM secara eksklusif sehingga semua query otomatis terparameterisasi.

| Test ID | Fungsi yang Diuji | Skenario | Ekspektasi |
|---------|-------------------|----------|------------|
| UT-SQLi-01 | `TransferForm.clean_destination_account` | Input `' OR '1'='1` pada nomor rekening | Form invalid, field error |
| UT-SQLi-02 | `TransferForm.clean_destination_account` | Input `1' UNION SELECT username,password FROM accounts_user--` | Form invalid, field error |
| UT-SQLi-03 | `TransferForm.clean_destination_account` | Input `1111111111'; DROP TABLE transactions_account;--` | Form invalid, field error |
| UT-SQLi-04 | `TransferForm.clean_destination_account` | Input `1111111111 OR 1=1` | Form invalid, field error |
| UT-SQLi-05 | `TransferForm.clean_destination_account` | Input `1234567890` (10 digit valid) | Form valid |
| UT-SQLi-06 | `TransferForm.clean_description` | Input `valid'; DROP TABLE--` | Form invalid, field error |
| UT-SQLi-07 | `transfer_view` (end-to-end) | POST dengan payload SQLi di destination_account | HTTP 200, nol Transfer tersimpan |
| UT-SQLi-08 | `view_history_view` | GET dengan `?q=... UNION SELECT...` | HTTP 200, tidak ada error |
| UT-SQLi-09 | `execute_transfer` | Transfer normal dengan amount Decimal | Transfer berhasil, saldo terpotong benar |
| UT-SQLi-10 | `OpenAccountForm.clean_username` | Input `admin' OR '1'='1` | Form invalid |
| UT-SQLi-11 | `OpenAccountForm.clean_username` | Input `admin'; DROP TABLE accounts_user;--` | Form invalid |
| UT-SQLi-12 | `DepositForm.clean_account_number` | Input `1111111111' OR '1'='1` | Form invalid |
| UT-SQLi-13 | `deposit_view` (end-to-end) | POST dengan payload SQLi di account_number | HTTP 200, nol deposit tersimpan |
| UT-SQLi-14 | Queryset scoping (IDOR) | User A mengakses history User B | Data user B tidak muncul |
| UT-SQLi-15 | `transaction_detail_view` (IDOR) | User A mengakses UUID transaksi User B | HTTP 404 |
| UT-SQLi-16 | DB `CheckConstraint` | Paksa simpan balance -1 via ORM langsung | `IntegrityError` |

---

### 3.2 Code Injection Prevention (XSS & SSTI)

Code injection — khususnya Cross-Site Scripting (XSS) dan Server-Side Template Injection (SSTI) — dicegah melalui validasi allowlist regex di layer form Django dan HTML auto-escape bawaan Django Template Engine.

| Test ID | Fungsi yang Diuji | Skenario | Ekspektasi |
|---------|-------------------|----------|------------|
| UT-CI-01 | `RegisterForm.clean_username` | Input `<script>alert(1)</script>` | Form invalid, field error |
| UT-CI-02 | `RegisterForm.clean_username` | Input `"><img src=x onerror=alert(1)>` | Form invalid, field error |
| UT-CI-03 | `RegisterForm.clean_username` | Input `user name with space` | Form invalid (spasi tidak diizinkan) |
| UT-CI-04 | `RegisterForm.clean_username` | Input `valid_User_123` | Form valid |
| UT-CI-05 | `UpdateProfileForm.clean_first_name` | Input `<script>alert(1)</script>` | Form invalid |
| UT-CI-06 | `UpdateProfileForm.clean_first_name` | Input `Bobby; DROP TABLE--` | Form invalid |
| UT-CI-07 | `UpdateProfileForm.clean_last_name` | Input `<script>alert(1)</script>` | Form invalid |
| UT-CI-08 | `UpdateProfileForm` | Input `Justin Pratama-Dwi` | Form valid |
| UT-CI-09 | `TransferForm.clean_description` | Input `<script>alert(1)</script>` | Form invalid |
| UT-CI-10 | `TransferForm.clean_description` | Input `{{7*7}}` (SSTI) | Form invalid |
| UT-CI-11 | `TransferForm.clean_description` | Input `{%import os%}` (SSTI) | Form invalid |
| UT-CI-12 | `TransferForm.clean_description` | Input `Bayar makan siang (kantor) - meja 5/A.` | Form valid |
| UT-CI-13 | `PayBillsForm.clean_biller_name` | Input `<script>alert(1)</script>` | Form invalid |
| UT-CI-14 | `PayBillsForm.clean_biller_name` | Input `PLN Postpaid & Co.` | Form valid |
| UT-CI-15 | `PayBillsForm.clean_reference_number` | Input `<script>` | Form invalid |
| UT-CI-16 | `PayBillsForm.clean_reference_number` | Input `ref with space` | Form invalid |
| UT-CI-17 | `PurchaseForm.clean_product_detail` | Input `<script>alert(1)</script>` | Form invalid |
| UT-CI-18 | `PurchaseForm.clean_product_detail` | Input `Telkomsel 5GB 30-hari` | Form valid |
| UT-CI-19 | `PurchaseForm.product_type` | Input `malware` (di luar choices) | Form invalid |
| UT-CI-20 | `transfer_view` (end-to-end) | POST dengan XSS di description | Transfer tidak tersimpan, DB bersih |
| UT-CI-21 | Template auto-escape — history | Inject `<script>` ke DB langsung, render view | Tag `<script>` tidak muncul di HTML, ter-escape ke `&lt;script&gt;` |
| UT-CI-22 | Template auto-escape — SSTI | Inject `{{7*7}}` ke DB, render history | `>49<` tidak muncul di response |
| UT-CI-23 | Template auto-escape — login | POST username berisi `<script>`, render halaman | Payload tidak di-render mentah |
| UT-CI-24 | `SecurityHeadersMiddleware` — CSP | GET ke halaman mana pun | Header `Content-Security-Policy: default-src 'self'` ada |
| UT-CI-25 | `SecurityHeadersMiddleware` — Referrer | GET ke halaman mana pun | `Referrer-Policy: strict-origin-when-cross-origin` |
| UT-CI-26 | Django setting — X-Frame-Options | GET ke halaman mana pun | `X-Frame-Options: DENY` |
| UT-CI-27 | Django setting — MIME sniffing | GET ke halaman mana pun | `X-Content-Type-Options: nosniff` |
| UT-CI-28 | `OpenAccountForm.clean_username` | Input `<script>alert(1)</script>` | Form invalid |
| UT-CI-29 | `DepositForm.clean_account_number` | Input `<script>` | Form invalid |
| UT-CI-30 | Template auto-escape — audit log | Inject detail `<script>` ke AuditLog, render view | Payload di-escape, tidak dieksekusi |

---

### 3.3 CSRF Protection

CSRF dicegah melalui `CsrfViewMiddleware` yang aktif di seluruh middleware chain dan penggunaan `{% csrf_token %}` di semua form POST. Tidak ada satu pun view yang memakai `@csrf_exempt`.

| Test ID | Endpoint yang Diuji | Skenario | Ekspektasi |
|---------|---------------------|----------|------------|
| UT-CSRF-01 | `POST /accounts/login/` | Request POST tanpa CSRF token | HTTP 403 |
| UT-CSRF-02 | `POST /accounts/register/` | Request POST tanpa CSRF token | HTTP 403 |
| UT-CSRF-03 | `POST /accounts/logout/` | Request POST tanpa CSRF token saat sudah login | HTTP 403, session tetap ada |
| UT-CSRF-04 | `POST /accounts/profile/` | Request POST tanpa CSRF token | HTTP 403 |
| UT-CSRF-05 | `POST /transfer/` | Request POST tanpa CSRF token | HTTP 403, nol Transfer tersimpan |
| UT-CSRF-06 | `POST /pay-bills/` | Request POST tanpa CSRF token | HTTP 403, nol BillPayment tersimpan |
| UT-CSRF-07 | `POST /purchase/` | Request POST tanpa CSRF token | HTTP 403, nol DigitalPurchase tersimpan |
| UT-CSRF-08 | Custom CSRF failure view | Trigger CSRF failure | Response HTTP 403 dari `mobile_banking.views.csrf_failure` |
| UT-CSRF-09 | `GET /transfer/` | GET request (tidak butuh CSRF) | HTTP 200 normal |
| UT-CSRF-10 | `POST /admin-panel/users/<id>/unlock/` | POST tanpa CSRF token, admin login | HTTP 403, user tetap terkunci |
| UT-CSRF-11 | `POST /admin-panel/teller/open-account/` | POST tanpa CSRF token | HTTP 403 |
| UT-CSRF-12 | `POST /admin-panel/teller/deposit/` | POST tanpa CSRF token | HTTP 403, nol deposit tersimpan |
| UT-CSRF-13 | Settings — middleware | Cek `CsrfViewMiddleware` ada di `MIDDLEWARE` | Ada di list |
| UT-CSRF-14 | Settings — CORS | `CORS_ALLOWED_ORIGINS` dan `CORS_ALLOW_ALL_ORIGINS` | `[]` dan `False` |
| UT-CSRF-15 | Settings — failure view | `CSRF_FAILURE_VIEW` | `'mobile_banking.views.csrf_failure'` |
| UT-CSRF-16 | `GET /accounts/logout/` | Logout via GET | Session tidak terhapus (logout butuh POST) |

---

### 3.4 Broken Authentication Mitigation

Broken authentication diatasi melalui kombinasi: password hashing PBKDF2-SHA256, account lockout setelah 5 kali gagal, session fixation prevention, IP-based rate limiting, dan penerapan prinsip least privilege via `@role_required`.

| Test ID | Fungsi yang Diuji | Skenario | Ekspektasi |
|---------|-------------------|----------|------------|
| UT-BA-01 | `User.objects.create_user` | Cek field `password` setelah registrasi | Dimulai dengan `pbkdf2_sha256`, tidak mengandung plaintext |
| UT-BA-02 | `login_view` | Login dengan kredensial benar | HTTP 302 ke `/dashboard/`, `SESSION_KEY` ada di session |
| UT-BA-03 | `login_view` | Login dengan password salah | HTTP 200, tidak ada session, tampil pesan error |
| UT-BA-04 | `login_view` | Login dengan username yang tidak ada | HTTP 200, pesan sama (tidak bocorkan keberadaan user) |
| UT-BA-05 | `login_view` + `User.is_locked` | 5 kali login salah berturut-turut | `is_locked=True`, `failed_login_count >= 5` |
| UT-BA-06 | `login_view` — lockout | Login dengan password benar tapi akun terkunci | HTTP 200, tidak ada session, tampil pesan "Akun terkunci" |
| UT-BA-07 | `login_view` — reset count | Login berhasil setelah sebelumnya gagal | `failed_login_count` kembali ke 0 |
| UT-BA-08 | `request.session.cycle_key()` — login | Cek session key sebelum dan sesudah login | Session key berubah (anti session fixation) |
| UT-BA-09 | `request.session.cycle_key()` — register | Cek session key sebelum dan sesudah register | Session key berubah |
| UT-BA-10 | `logout_view` | Logout lalu akses halaman protected | HTTP 302 redirect ke login |
| UT-BA-11 | `login_required` / redirect | Akses dashboard tanpa login | HTTP 302 ke `/accounts/login/` |
| UT-BA-12 | `RateLimitMiddleware` | 10x POST ke `/accounts/login/` dari IP yang sama | Request ke-11 mendapat HTTP 429 |
| UT-BA-13 | `RateLimitMiddleware` — XFF | 10x POST dengan header `X-Forwarded-For` yang sama | Request ke-11 mendapat HTTP 429 |
| UT-BA-14 | Session cookie `HttpOnly` | Cek cookie setelah login | Flag `httponly` aktif |
| UT-BA-15 | Settings — `SameSite` | Cek `SESSION_COOKIE_SAMESITE` | `'Lax'` |
| UT-BA-16 | Settings — session age | Cek `SESSION_COOKIE_AGE` | `1800` detik |
| UT-BA-17 | `validate_password` | Password 4 karakter | `ValidationError` |
| UT-BA-18 | `validate_password` | Password `'password'` (terlalu umum) | `ValidationError` |
| UT-BA-19 | `validate_password` | Password `'12345678901'` (all numeric) | `ValidationError` |
| UT-BA-20 | `validate_password` | Password `'Tr0ub4dor&3Squiggle'` | Lolos tanpa error |
| UT-BA-21 | `AuditLog` — login sukses | Login berhasil | Record `LOGIN_SUCCESS` tersimpan |
| UT-BA-22 | `AuditLog` — login gagal | Login gagal | Record `LOGIN_FAILED` tersimpan |
| UT-BA-23 | `@role_required('admin')` | Nasabah akses halaman admin | HTTP 403 |
| UT-BA-24 | `@role_required('admin')` | Anonymous akses halaman admin | HTTP 302 ke login |
| UT-BA-25 | `@role_required('teller')` | Admin akses halaman teller | HTTP 403 |
| UT-BA-26 | `@role_required('teller')` | Nasabah akses halaman teller | HTTP 403 |
| UT-BA-27 | `@role_required('nasabah')` | Teller akses endpoint transfer nasabah | HTTP 403 |
| UT-BA-28 | `unlock_user_view` | Admin unlock user yang terkunci via POST | `is_locked=False`, `failed_login_count=0` |
| UT-BA-29 | `unlock_user_view` | Cek AuditLog setelah unlock | Record `UNLOCK_USER` tersimpan |
| UT-BA-30 | `unlock_user_view` — GET | Admin hit endpoint unlock via GET | User tetap terkunci |
| UT-BA-31 | `register_view` | Registrasi user baru | User tersimpan dengan `role='nasabah'`, Account terbuat |
| UT-BA-32 | `role_required` decorator | Cek decorator mengembalikan callable | Callable |

---

## 4. Hasil Pengujian

```
========================= test session results ==========================
platform win32 -- Python 3.13.1, pytest-9.0.3, pluggy-1.6.0
django: version: 5.2.13, settings: mobile_banking.settings

collected 132 items

accounts/tests.py    .....................................(41 tests)
transactions/tests.py .................................(49 tests)
admin_panel/tests.py .................................(42 tests)

=================== 132 passed in 156.35s (0:02:36) ====================
```

**Semua 132 test case berhasil passed.** Tidak ada test yang failed atau error.

---

## 5. Distribusi Test per Kategori

| Kategori | Jumlah Test | File Utama |
|----------|-------------|------------|
| SQL Injection Prevention | 29 | `transactions/tests.py`, `admin_panel/tests.py` |
| Code Injection Prevention | 37 | semua 3 file |
| CSRF Protection | 22 | semua 3 file |
| Broken Authentication | 44 | `accounts/tests.py`, `admin_panel/tests.py` |
| **Total** | **132** | — |

> Beberapa test secara bersamaan menguji lebih dari satu kategori (misalnya test yang memverifikasi bahwa form validation memblokir payload sekaligus mencegah data masuk ke DB). Pengelompokan di atas berdasarkan fokus utama masing-masing test.

---

## 6. Temuan dan Catatan

### Yang Terbukti Aman via Testing

- Seluruh free-text field di form (username, nama, deskripsi, biller, dll.) menolak karakter di luar allowlist, termasuk semua payload XSS dan SQL meta-character yang diuji.
- `execute_transfer` secara konsisten menggunakan ORM, tidak ada raw SQL — terbukti dari hasil transfer yang akurat dan tidak ada query injection selama pengujian.
- Session fixation tidak bisa terjadi karena `cycle_key()` dipanggil baik saat login maupun register.
- Rate limiter aktif dan membatasi percobaan login dari IP yang sama.
- Semua endpoint write (POST/PUT/DELETE) memerlukan CSRF token — diverifikasi dengan `Client(enforce_csrf_checks=True)`.
- Role-based access berjalan konsisten: nasabah tidak bisa ke admin/teller, teller tidak bisa ke admin, dan sebaliknya.

### Catatan

- `SESSION_COOKIE_SECURE = False` disengaja untuk development di localhost (tanpa HTTPS). Di production harus diubah ke `True`.
- Middleware rate limiting berbasis file cache (`FileBasedCache`). Setiap test secara otomatis melakukan `cache.clear()` via fixture `autouse` agar tidak ada interferensi antar test.
- Test integrasi berjalan cukup lambat (~2.5 menit) karena setiap test yang menyentuh DB membuat ulang schema (pytest-django `--reuse-db` bisa dipakai untuk mempercepat di lain waktu).

---

*Kelompok LauSapePruy — PKPL26/36 — Genap 2025/2026*
