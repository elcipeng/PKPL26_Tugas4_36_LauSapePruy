from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render

from accounts.decorators import role_required
from accounts.forms import LoginForm, RegisterForm, UpdateProfileForm
from accounts.models import User
from accounts.utils import get_client_ip
from admin_panel.models import AuditLog


def login_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    if request.method == 'POST':
        form = LoginForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data['username']
            password = form.cleaned_data['password']
            user_obj = User.objects.filter(username=username).first()
            if user_obj and user_obj.is_locked:
                messages.error(request, "Akun terkunci. Hubungi administrator.")
                return render(request, 'accounts/login.html', {'form': form})
            user = authenticate(request, username=username, password=password)
            if user is not None:
                user_obj = user_obj or user
                user_obj.failed_login_count = 0
                user_obj.save()
                request.session.cycle_key()
                login(request, user)
                AuditLog.objects.create(
                    actor=user,
                    action='LOGIN_SUCCESS',
                    ip_address=get_client_ip(request),
                )
                return redirect('dashboard')
            else:
                if user_obj:
                    user_obj.failed_login_count += 1
                    if user_obj.failed_login_count >= 5:
                        user_obj.is_locked = True
                    user_obj.save()
                    AuditLog.objects.create(
                        actor=user_obj,
                        action='LOGIN_FAILED',
                        ip_address=get_client_ip(request),
                    )
                messages.error(request, "Username atau password salah.")
    else:
        form = LoginForm()
    return render(request, 'accounts/login.html', {'form': form})


def logout_view(request):
    if request.method == 'POST':
        logout(request)
        return redirect('login')
    return redirect('login')


def register_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    if request.method == 'POST':
        form = RegisterForm(request.POST)
        if form.is_valid():
            from transactions.models import Account
            from transactions.utils import generate_account_number
            user = User.objects.create_user(
                username=form.cleaned_data['username'],
                password=form.cleaned_data['password1'],
                email=form.cleaned_data.get('email', ''),
            )
            Account.objects.create(
                user=user,
                account_number=generate_account_number(),
            )
            request.session.cycle_key()
            login(request, user)
            return redirect('dashboard')
    else:
        form = RegisterForm()
    return render(request, 'accounts/register.html', {'form': form})


@login_required
def update_profile_view(request):
    if request.method == 'POST':
        form = UpdateProfileForm(request.POST)
        if form.is_valid():
            request.user.email = form.cleaned_data.get('email', '')
            request.user.first_name = form.cleaned_data.get('first_name', '')
            request.user.last_name = form.cleaned_data.get('last_name', '')
            request.user.save()
            messages.success(request, "Profil berhasil diperbarui.")
            return redirect('update_profile')
    else:
        form = UpdateProfileForm(initial={
            'email': request.user.email,
            'first_name': request.user.first_name,
            'last_name': request.user.last_name,
        })
    return render(request, 'accounts/profile.html', {'form': form})


@login_required
def dashboard_view(request):
    if request.user.role == 'teller':
        return redirect('teller_customers')
    if request.user.role == 'admin':
        return redirect('manage_users')
    from transactions.models import Account, Transaction
    account = Account.objects.filter(user=request.user).first()
    recent_txns = []
    if account:
        recent_txns = Transaction.objects.filter(account=account).order_by('-created_at')[:5]
    return render(request, 'transactions/dashboard.html', {
        'account': account,
        'recent_txns': recent_txns,
    })
