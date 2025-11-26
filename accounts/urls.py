# accounts/urls.py

from django.urls import path
from . import views

app_name = 'accounts'

urlpatterns = [
    # Simple token auth
    path('register/', views.RegisterView.as_view(), name='register'),
    path('login/', views.LoginView.as_view(), name='login'),
    path('logout/', views.LogoutView.as_view(), name='logout'),
    path('refresh/', views.RefreshTokenView.as_view(), name='refresh'),
    
    # OAuth 2.0
    path('oauth/<str:provider>/', views.OAuthLoginView.as_view(), name='oauth_login'),
    path('oauth/<str:provider>/callback/', views.OAuthCallbackView.as_view(), name='oauth_callback'),
    
    # Protected endpoints
    path('profile/', views.ProfileView.as_view(), name='profile'),
    path('dashboard/', views.DashboardView.as_view(), name='dashboard'),
    
    # Debug
    path('debug/', views.DebugAuthView.as_view(), name='debug'),
]