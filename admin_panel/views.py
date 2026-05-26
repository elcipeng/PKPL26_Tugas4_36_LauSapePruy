from django.contrib import messages
from django.db import transaction as db_transaction
from django.shortcuts import get_object_or_404, redirect, render

from accounts.decorators import role_required
from accounts.models import User
from accounts.utils import get_client_ip
from admin_panel.forms import DepositForm, OpenAccountForm
from admin_panel.models import AuditLog
from transactions.models import Account, Transaction
from transactions.utils import generate_account_number


@role_required('admin')
def manage_user_view(request):
    users = User.objects.all().order_by('username')
    return render(request, 'admin_panel/manage_users.html', {'users': users})


@role_required('admin')
def all_transactions_view(request):
    txn_list = Transaction.objects.select_related('account__user').order_by('-created_at')
    return render(request, 'admin_panel/all_transactions.html', {'txn_list': txn_list})


@role_required('admin')
def audit_log_view(request):
    logs = AuditLog.objects.select_related('actor').order_by('-timestamp')
    return render(request, 'admin_panel/audit_log.html', {'logs': logs})


@role_required('admin')
def unlock_user_view(request, user_id):
    if request.method == 'POST':
        user = get_object_or_404(User, pk=user_id)
        user.is_locked = False
        user.failed_login_count = 0
        user.save()
        AuditLog.objects.create(
            actor=request.user,
            action='UNLOCK_USER',
            ip_address=get_client_ip(request),
            detail=f'Unlocked user {user.username}',
        )
        messages.success(request, f"Akun {user.username} berhasil dibuka.")
    return redirect('manage_users')


@role_required('teller')
def open_account_view(request):
    if request.method == 'POST':
        form = OpenAccountForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data['username']
            try:
                user = User.objects.get(username=username)
            except User.DoesNotExist:
                form.add_error('username', 'User tidak ditemukan.')
            else:
                if Account.objects.filter(user=user).exists():
                    form.add_error('username', 'User sudah memiliki rekening.')
                else:
                    Account.objects.create(
                        user=user,
                        account_number=generate_account_number(),
                    )
                    AuditLog.objects.create(
                        actor=request.user,
                        action='OPEN_ACCOUNT',
                        ip_address=get_client_ip(request),
                        detail=f'Membuka rekening untuk {username}',
                    )
                    messages.success(request, f"Rekening untuk {username} berhasil dibuat.")
                    return redirect('teller_customers')
    else:
        form = OpenAccountForm()
    return render(request, 'admin_panel/teller_open_account.html', {'form': form})


@role_required('teller')
def deposit_view(request):
    if request.method == 'POST':
        form = DepositForm(request.POST)
        if form.is_valid():
            account_number = form.cleaned_data['account_number']
            amount = form.cleaned_data['amount']
            with db_transaction.atomic():
                acc = Account.objects.select_for_update().filter(
                    account_number=account_number, is_active=True
                ).first()
                if not acc:
                    form.add_error('account_number', 'Nomor rekening tidak ditemukan atau tidak aktif.')
                else:
                    acc.balance += amount
                    acc.save()
                    Transaction.objects.create(
                        account=acc,
                        amount=amount,
                        transaction_type='deposit',
                        status='success',
                    )
                    AuditLog.objects.create(
                        actor=request.user,
                        action='DEPOSIT',
                        ip_address=get_client_ip(request),
                        detail=f'Deposit {amount} ke rekening {account_number}',
                    )
                    messages.success(request, "Deposit berhasil.")
                    return redirect('teller_customers')
    else:
        form = DepositForm()
    return render(request, 'admin_panel/teller_deposit.html', {'form': form})


@role_required('teller')
def view_customers_view(request):
    accounts = Account.objects.select_related('user').order_by('user__username')
    return render(request, 'admin_panel/teller_customers.html', {'accounts': accounts})
