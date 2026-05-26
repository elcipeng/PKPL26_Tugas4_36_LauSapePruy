from django.contrib import admin
from django.urls import path, include
from django.views.generic import RedirectView

handler400 = 'mobile_banking.views.bad_request'
handler403 = 'mobile_banking.views.permission_denied'
handler404 = 'mobile_banking.views.page_not_found'
handler500 = 'mobile_banking.views.server_error'

urlpatterns = [
    path('', RedirectView.as_view(url='/accounts/login/', permanent=False)),
    path('admin/', admin.site.urls),
    path('accounts/', include('accounts.urls')),
    path('', include('transactions.urls')),
    path('admin-panel/', include('admin_panel.urls')),
]
