import random

from django.db import transaction as db_transaction


def generate_account_number():
    from transactions.models import Account
    while True:
        number = ''.join([str(random.randint(0, 9)) for _ in range(10)])
        if not Account.objects.filter(account_number=number).exists():
            return number


@db_transaction.atomic
def execute_transfer(source_id, destination_number, amount, description):
    from transactions.models import Account, Transfer
    source = Account.objects.select_for_update().get(pk=source_id)
    destination = Account.objects.select_for_update().get(account_number=destination_number)
    if source.balance < amount:
        raise ValueError("Saldo tidak mencukupi.")
    source.balance -= amount
    destination.balance += amount
    source.save()
    destination.save()
    return Transfer.objects.create(
        account=source,
        source_account=source,
        destination_account=destination.account_number,
        amount=amount,
        transaction_type='transfer',
        status='success',
        description=description or '',
    )
