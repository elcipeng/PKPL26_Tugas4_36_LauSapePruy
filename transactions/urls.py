from django.urls import path
from accounts.views import dashboard_view
from . import views

urlpatterns = [
    path('dashboard/', dashboard_view, name='dashboard'),
    path('transfer/', views.transfer_view, name='transfer_funds'),
    path('pay-bills/', views.pay_bills_view, name='pay_bills'),
    path('purchase/', views.purchase_digital_view, name='purchase_digital'),
    path('balance/', views.view_balance_view, name='view_balance'),
    path('history/', views.view_history_view, name='view_history'),
    path('mutasi/', views.view_history_view, name='mutasi'),
    path('history/<uuid:transaction_id>/', views.transaction_detail_view, name='transaction_detail'),
]
