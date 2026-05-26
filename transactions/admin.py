from django.contrib import admin

from .models import Account, BillPayment, DigitalPurchase, Transaction, Transfer

admin.site.register(Account)
admin.site.register(Transaction)
admin.site.register(Transfer)
admin.site.register(BillPayment)
admin.site.register(DigitalPurchase)
