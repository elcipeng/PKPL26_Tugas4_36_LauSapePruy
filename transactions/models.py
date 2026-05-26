import uuid

from django.conf import settings
from django.db import models
from django.db.models import CheckConstraint, Q


class Account(models.Model):
    account_number = models.CharField(max_length=20, unique=True)
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    balance = models.DecimalField(max_digits=15, decimal_places=2, default=0)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            CheckConstraint(condition=Q(balance__gte=0), name='balance_non_negative'),
        ]

    def __str__(self):
        return f"{self.account_number} — {self.user}"


class Transaction(models.Model):
    transaction_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    account = models.ForeignKey(Account, on_delete=models.PROTECT)
    amount = models.DecimalField(max_digits=15, decimal_places=2)
    transaction_type = models.CharField(
        max_length=20,
        choices=[
            ('transfer', 'Transfer'),
            ('payment', 'Payment'),
            ('purchase', 'Purchase'),
            ('deposit', 'Deposit'),
        ],
    )
    status = models.CharField(
        max_length=20,
        choices=[('pending', 'Pending'), ('success', 'Success'), ('failed', 'Failed')],
        default='pending',
    )
    created_at = models.DateTimeField(auto_now_add=True)
    description = models.CharField(max_length=255, blank=True)

    class Meta:
        constraints = [
            CheckConstraint(condition=Q(amount__gt=0), name='amount_positive'),
        ]

    def __str__(self):
        return f"{self.transaction_type} — {self.amount} ({self.status})"


class Transfer(Transaction):
    source_account = models.ForeignKey(
        Account, on_delete=models.PROTECT, related_name='outgoing_transfers'
    )
    destination_account = models.CharField(max_length=20)

    def __str__(self):
        return f"Transfer {self.amount} → {self.destination_account}"


class BillPayment(Transaction):
    biller_name = models.CharField(max_length=100)
    reference_number = models.CharField(max_length=50)

    def __str__(self):
        return f"Bill {self.biller_name} — {self.amount}"


class DigitalPurchase(Transaction):
    product_type = models.CharField(max_length=50)
    product_detail = models.CharField(max_length=255)

    def __str__(self):
        return f"{self.product_type}: {self.product_detail}"
