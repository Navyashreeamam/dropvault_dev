# accounts/models.py

import secrets
from django.db import models
from django.contrib.auth.models import AbstractUser
from django.utils import timezone
from datetime import timedelta
from django.conf import settings


class User(AbstractUser):
    """Extended User model with OAuth support"""
    email = models.EmailField(unique=True)
    email_verified = models.BooleanField(default=False)
    
    # OAuth fields
    oauth_provider = models.CharField(
        max_length=20,
        choices=[
            ('email', 'Email/Password'),
            ('google', 'Google'),
            ('github', 'GitHub'),
        ],
        default='email'
    )
    oauth_id = models.CharField(max_length=255, blank=True, null=True)
    avatar_url = models.URLField(blank=True, null=True)
    
    # Metadata
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    last_login_at = models.DateTimeField(null=True, blank=True)
    
    USERNAME_FIELD = 'email'
    REQUIRED_FIELDS = ['username']
    
    class Meta:
        db_table = 'users'
        indexes = [
            models.Index(fields=['email']),
            models.Index(fields=['oauth_provider', 'oauth_id']),
        ]
    
    def __str__(self):
        return self.email
    
    def update_last_login(self):
        """Update last login timestamp"""
        self.last_login_at = timezone.now()
        self.save(update_fields=['last_login_at'])


class AccessToken(models.Model):
    """Access tokens for API authentication"""
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='access_tokens')
    token = models.CharField(max_length=128, unique=True, db_index=True)
    
    # Token metadata
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    last_used_at = models.DateTimeField(null=True, blank=True)
    
    # Security
    is_active = models.BooleanField(default=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=255, blank=True)
    
    class Meta:
        db_table = 'access_tokens'
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['token']),
            models.Index(fields=['user', 'is_active']),
            models.Index(fields=['expires_at']),
        ]
    
    def __str__(self):
        return f"{self.user.email} - {self.token[:10]}..."
    
    @classmethod
    def generate_token(cls):
        """Generate cryptographically secure token"""
        return secrets.token_urlsafe(48)
    
    @classmethod
    def create_for_user(cls, user, request=None):
        """Create new access token for user"""
        token = cls.generate_token()
        expires_at = timezone.now() + settings.AUTH_SETTINGS['ACCESS_TOKEN_LIFETIME']
        
        # Extract request metadata
        ip_address = None
        user_agent = ''
        if request:
            ip_address = cls.get_client_ip(request)
            user_agent = request.META.get('HTTP_USER_AGENT', '')[:255]
        
        return cls.objects.create(
            user=user,
            token=token,
            expires_at=expires_at,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    
    @staticmethod
    def get_client_ip(request):
        """Extract client IP from request"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            return x_forwarded_for.split(',')[0].strip()
        return request.META.get('REMOTE_ADDR')
    
    def is_valid(self):
        """Check if token is still valid"""
        return (
            self.is_active and
            self.expires_at > timezone.now()
        )
    
    def revoke(self):
        """Revoke this token"""
        self.is_active = False
        self.save(update_fields=['is_active'])
    
    def update_last_used(self):
        """Update last used timestamp"""
        self.last_used_at = timezone.now()
        self.save(update_fields=['last_used_at'])


class RefreshToken(models.Model):
    """Refresh tokens for obtaining new access tokens"""
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='refresh_tokens')
    token = models.CharField(max_length=128, unique=True, db_index=True)
    
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    is_active = models.BooleanField(default=True)
    
    # Link to access token (optional)
    access_token = models.OneToOneField(
        AccessToken,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='refresh_token'
    )
    
    class Meta:
        db_table = 'refresh_tokens'
        ordering = ['-created_at']
    
    @classmethod
    def create_for_user(cls, user, access_token=None):
        """Create refresh token"""
        token = AccessToken.generate_token()
        expires_at = timezone.now() + settings.AUTH_SETTINGS['REFRESH_TOKEN_LIFETIME']
        
        return cls.objects.create(
            user=user,
            token=token,
            expires_at=expires_at,
            access_token=access_token,
        )
    
    def is_valid(self):
        """Check if refresh token is valid"""
        return self.is_active and self.expires_at > timezone.now()


class OAuthState(models.Model):
    """Store OAuth state parameter for CSRF protection"""
    state = models.CharField(max_length=128, unique=True, db_index=True)
    provider = models.CharField(max_length=20)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    
    class Meta:
        db_table = 'oauth_states'
    
    @classmethod
    def create_state(cls, provider):
        """Generate OAuth state token"""
        state = secrets.token_urlsafe(32)
        expires_at = timezone.now() + timedelta(minutes=10)
        return cls.objects.create(
            state=state,
            provider=provider,
            expires_at=expires_at,
        )
    
    def is_valid(self):
        """Check if state is valid"""
        return self.expires_at > timezone.now()