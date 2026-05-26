from django.contrib import messages
from django.db import transaction as db_transaction
from django.shortcuts import get_object_or_404, redirect, render

from accounts.decorators import role_required
from accounts.utils import get_client_ip
from admin_panel.models import AuditLog
from transactions.forms import PayBillsForm, PurchaseForm, TransferForm
from transactions.models import Account, BillPayment, DigitalPurchase, Transaction
from transactions.utils import execute_transfer


@role_required('nasabah')
def transfer_view(request):
    source_account = get_object_or_404(Account, user=request.user, is_active=True)
    if request.method == 'POST':
        form = TransferForm(request.POST)
        if form.is_valid():
            destination_number = form.cleaned_data['destination_account']
            amount = form.cleaned_data['amount']
            description = form.cleaned_data.get('description', '')
            destination = Account.objects.filter(
                account_number=destination_number, is_active=True
            ).first()
            if not destination:
                form.add_error('destination_account', 'Nomor rekening tidak ditemukan.')
            elif destination == source_account:
                form.add_error('destination_account', 'Tidak bisa transfer ke rekening sendiri.')
            else:
                try:
                    execute_transfer(source_account.id, destination_number, amount, description)
                    AuditLog.objects.create(
                        actor=request.user,
                        action='TRANSFER',
                        ip_address=get_client_ip(request),
                        detail=f'Ke {destination_number} sejumlah {amount}',
                    )
                    messages.success(request, "Transfer berhasil.")
                    return redirect('view_history')
                except ValueError as e:
                    form.add_error('amount', str(e))
    else:
        form = TransferForm()
    return render(request, 'transactions/transfer.html', {
        'form': form,
        'source_account': source_account,
    })


@role_required('nasabah')
def pay_bills_view(request):
    account = get_object_or_404(Account, user=request.user, is_active=True)
    if request.method == 'POST':
        form = PayBillsForm(request.POST)
        if form.is_valid():
            amount = form.cleaned_data['amount']
            with db_transaction.atomic():
                acc = Account.objects.select_for_update().get(pk=account.pk)
                if acc.balance < amount:
                    form.add_error('amount', 'Saldo tidak mencukupi.')
                else:
                    acc.balance -= amount
                    acc.save()
                    BillPayment.objects.create(
                        account=acc,
                        amount=amount,
                        transaction_type='payment',
                        status='success',
                        biller_name=form.cleaned_data['biller_name'],
                        reference_number=form.cleaned_data['reference_number'],
                    )
                    messages.success(request, "Pembayaran tagihan berhasil.")
                    return redirect('view_history')
    else:
        form = PayBillsForm()
    return render(request, 'transactions/pay_bills.html', {'form': form, 'account': account})


@role_required('nasabah')
def purchase_digital_view(request):
    account = get_object_or_404(Account, user=request.user, is_active=True)
    if request.method == 'POST':
        form = PurchaseForm(request.POST)
        if form.is_valid():
            amount = form.cleaned_data['amount']
            with db_transaction.atomic():
                acc = Account.objects.select_for_update().get(pk=account.pk)
                if acc.balance < amount:
                    form.add_error('amount', 'Saldo tidak mencukupi.')
                else:
                    acc.balance -= amount
                    acc.save()
                    DigitalPurchase.objects.create(
                        account=acc,
                        amount=amount,
                        transaction_type='purchase',
                        status='success',
                        product_type=form.cleaned_data['product_type'],
                        product_detail=form.cleaned_data['product_detail'],
                    )
                    messages.success(request, "Pembelian berhasil.")
                    return redirect('view_history')
    else:
        form = PurchaseForm()
    return render(request, 'transactions/purchase.html', {'form': form, 'account': account})


@role_required('nasabah')
def view_balance_view(request):
    account = get_object_or_404(Account, user=request.user)
    return render(request, 'transactions/balance.html', {'account': account})


@role_required('nasabah')
def view_history_view(request):
    account = get_object_or_404(Account, user=request.user)
    txn_list = Transaction.objects.filter(account=account).order_by('-created_at')
    q = request.GET.get('q', '').strip()
    if q and len(q) <= 100:
        txn_list = txn_list.filter(description__icontains=q)
    return render(request, 'transactions/history.html', {'txn_list': txn_list, 'q': q})


@role_required('nasabah')
def transaction_detail_view(request, transaction_id):
    txn = get_object_or_404(Transaction, transaction_id=transaction_id, account__user=request.user)
    return render(request, 'transactions/transaction_detail.html', {'txn': txn})
