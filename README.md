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
