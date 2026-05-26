import re

from django import forms


class OpenAccountForm(forms.Form):
    username = forms.CharField(max_length=150)

    def clean_username(self):
        value = self.cleaned_data['username']
        if not re.match(r'^[A-Za-z0-9_]+$', value):
            raise forms.ValidationError("Username hanya boleh mengandung huruf, angka, dan underscore.")
        return value


class DepositForm(forms.Form):
    account_number = forms.CharField(max_length=20, strip=True)
    amount = forms.DecimalField(max_digits=15, decimal_places=2, min_value=0.01)

    def clean_account_number(self):
        value = self.cleaned_data['account_number']
        if not re.match(r'^\d{10,20}$', value):
            raise forms.ValidationError("Nomor rekening harus terdiri dari 10–20 digit angka.")
        return value
