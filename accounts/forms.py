import re

from django import forms


class LoginForm(forms.Form):
    username = forms.CharField(max_length=150, strip=True)
    password = forms.CharField(widget=forms.PasswordInput, max_length=128)


class RegisterForm(forms.Form):
    username = forms.CharField(max_length=150)
    email = forms.EmailField(required=False)
    password1 = forms.CharField(widget=forms.PasswordInput, max_length=128)
    password2 = forms.CharField(widget=forms.PasswordInput, max_length=128)

    def clean_username(self):
        username = self.cleaned_data['username']
        if not re.match(r'^[A-Za-z0-9_]+$', username):
            raise forms.ValidationError("Username hanya boleh mengandung huruf, angka, dan underscore.")
        return username

    def clean(self):
        cleaned_data = super().clean()
        p1 = cleaned_data.get('password1')
        p2 = cleaned_data.get('password2')
        if p1 and p2 and p1 != p2:
            raise forms.ValidationError("Password tidak cocok.")
        return cleaned_data


class UpdateProfileForm(forms.Form):
    email = forms.EmailField(required=False)
    first_name = forms.CharField(max_length=50, required=False)
    last_name = forms.CharField(max_length=50, required=False)

    def clean_first_name(self):
        value = self.cleaned_data['first_name']
        if value and not re.match(r'^[A-Za-z\s\-]+$', value):
            raise forms.ValidationError("Nama hanya boleh mengandung huruf, spasi, dan tanda hubung.")
        return value

    def clean_last_name(self):
        value = self.cleaned_data['last_name']
        if value and not re.match(r'^[A-Za-z\s\-]+$', value):
            raise forms.ValidationError("Nama hanya boleh mengandung huruf, spasi, dan tanda hubung.")
        return value
