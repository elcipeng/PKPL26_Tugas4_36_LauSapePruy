import re

from django import forms


class TransferForm(forms.Form):
    destination_account = forms.CharField(max_length=20, strip=True)
    amount = forms.DecimalField(max_digits=15, decimal_places=2, min_value=0.01)
    description = forms.CharField(max_length=255, required=False, strip=True)

    def clean_destination_account(self):
        value = self.cleaned_data['destination_account']
        if not re.match(r'^\d{10,20}$', value):
            raise forms.ValidationError("Nomor rekening harus terdiri dari 10–20 digit angka.")
        return value

    def clean_description(self):
        value = self.cleaned_data['description']
        if value and not re.match(r'^[A-Za-z0-9\s\.\,\-\_\/\(\)]+$', value):
            raise forms.ValidationError("Keterangan hanya boleh mengandung huruf, angka, spasi, dan tanda baca umum.")
        return value


class PayBillsForm(forms.Form):
    biller_name = forms.CharField(max_length=100, strip=True)
    reference_number = forms.CharField(max_length=50, strip=True)
    amount = forms.DecimalField(max_digits=15, decimal_places=2, min_value=0.01)

    def clean_biller_name(self):
        value = self.cleaned_data['biller_name']
        if not re.match(r'^[A-Za-z0-9\s\.\,\-\_\&\/]+$', value):
            raise forms.ValidationError("Nama biller hanya boleh mengandung huruf, angka, spasi, dan tanda baca umum.")
        return value

    def clean_reference_number(self):
        value = self.cleaned_data['reference_number']
        if not re.match(r'^[A-Za-z0-9\-]+$', value):
            raise forms.ValidationError("Nomor referensi hanya boleh mengandung huruf, angka, dan tanda hubung.")
        return value


class PurchaseForm(forms.Form):
    PRODUCT_CHOICES = [
        ('pulsa', 'Pulsa'),
        ('data', 'Data Internet'),
        ('game', 'Game Voucher'),
    ]
    product_type = forms.ChoiceField(choices=PRODUCT_CHOICES)
    product_detail = forms.CharField(max_length=255, strip=True)
    amount = forms.DecimalField(max_digits=15, decimal_places=2, min_value=0.01)

    def clean_product_detail(self):
        value = self.cleaned_data['product_detail']
        if not re.match(r'^[A-Za-z0-9\s\.\-\+]+$', value):
            raise forms.ValidationError("Detail produk hanya boleh mengandung huruf, angka, spasi, titik, hubung, dan plus.")
        return value
