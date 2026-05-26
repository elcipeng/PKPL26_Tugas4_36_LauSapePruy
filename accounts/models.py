from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    role = models.CharField(
        max_length=20,
        choices=[('nasabah', 'Nasabah'), ('teller', 'Teller'), ('admin', 'Admin')],
        default='nasabah',
    )
    is_locked = models.BooleanField(default=False)
    failed_login_count = models.IntegerField(default=0)
    last_failed_login = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return self.username
