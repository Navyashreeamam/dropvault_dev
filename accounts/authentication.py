# accounts/authentication.py
from django.contrib.auth import get_user_model
from rest_framework import authentication
from rest_framework.exceptions import AuthenticationFailed
from .models import AccessToken
from django.utils import timezone
import logging

logger = logging.getLogger(__name__) # Add this

User = get_user_model()

class AccessTokenAuthentication(authentication.BaseAuthentication):
    """
    Custom authentication using the AccessToken model.
    """
    def authenticate(self, request):
        auth_header = request.META.get('HTTP_AUTHORIZATION')
        logger.debug(f"Auth header: {auth_header}") # Log header

        if not auth_header or not auth_header.startswith('Bearer '):
            logger.debug("No Bearer token found in header")
            return None  # No token provided, let other auth methods try

        token_key = auth_header.split(' ')[1]  # Get the token part after "Bearer "
        logger.debug(f"Token key received: {token_key[:20]}...") # Log first 20 chars

        try:
            token_obj = AccessToken.objects.get(token=token_key, is_active=True)
            logger.debug(f"Token found in DB: {token_obj.token[:20]}... for user {token_obj.user.email}")
        except AccessToken.DoesNotExist:
            logger.debug(f"Token not found in DB: {token_key[:20]}...")
            raise AuthenticationFailed('Invalid token.')

        if not token_obj.is_valid():  # Check if expired
            logger.debug(f"Token expired: {token_obj.token[:20]}...")
            # Optionally revoke the expired token
            token_obj.is_active = False
            token_obj.save()
            raise AuthenticationFailed('Token has expired.')

        # Update last used timestamp
        token_obj.update_last_used()
        logger.debug(f"Token authenticated for user: {token_obj.user.email}")

        # Return the user object (and token if needed)
        return (token_obj.user, token_obj)

    def authenticate_header(self, request):
        # Required for DRF to send a 401 response if auth fails
        return 'Bearer'
