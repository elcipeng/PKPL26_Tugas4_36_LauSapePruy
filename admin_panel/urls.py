from django.urls import path
from . import views

urlpatterns = [
    path('users/', views.manage_user_view, name='manage_users'),
    path('transactions/', views.all_transactions_view, name='all_transactions'),
    path('audit-log/', views.audit_log_view, name='audit_log'),
    path('users/<int:user_id>/unlock/', views.unlock_user_view, name='unlock_user'),
    path('teller/open-account/', views.open_account_view, name='teller_open_account'),
    path('teller/deposit/', views.deposit_view, name='teller_deposit'),
    path('teller/customers/', views.view_customers_view, name='teller_customers'),
]
