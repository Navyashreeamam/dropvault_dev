# accounts/middleware.py

from django.utils.deprecation import MiddlewareMixin
from django.http import JsonResponse
from .models import AccessToken
import logging

logger = logging.getLogger(__name__)


class TokenAuthenticationMiddleware(MiddlewareMixin):
    """
    Token authentication middleware
    ONLY protects /api/ endpoints (except public ones)
    ALLOWS all other paths (HTML, static files, etc.)
    """
    
    def process_request(self, request):
        path = request.path
        
        # ============================================
        # STEP 1: Allow ALL non-API paths
        # ============================================
        if not path.startswith('/api/'):
            logger.debug(f"✅ Allowing non-API path: {path}")
            return None  # Allow: /, /dashboard.html, /favicon.ico, etc.
        
        # ============================================
        # STEP 2: We're now in /api/* territory
        # Check if it's a public API endpoint
        # ============================================
        PUBLIC_API_ENDPOINTS = [
            '/api/auth/login/',
            '/api/auth/register/',
            '/api/auth/oauth/',
            '/api/auth/refresh/',
            '/api/auth/debug/',
            '/admin/',
            '/static/',
            '/media/',
        ]

        for public_endpoint in PUBLIC_API_ENDPOINTS:
            if path.startswith(public_endpoint):
                logger.debug(f"✅ Allowing public API: {path}")
                return None
        
        # ============================================
        # STEP 3: Protected API endpoint - require token
        # ============================================
        logger.debug(f"🔒 Protected API endpoint: {path}")
        
        auth_header = request.META.get('HTTP_AUTHORIZATION', '')
        
        if not auth_header:
            logger.warning(f"❌ No Authorization header for: {path}")
            return JsonResponse({
                'error': 'Authentication required',
                'detail': 'Missing Authorization header'
            }, status=401)
        
        if not auth_header.startswith('Bearer '):
            logger.warning(f"❌ Invalid Authorization format for: {path}")
            return JsonResponse({
                'error': 'Authentication required',
                'detail': 'Authorization header must start with "Bearer "'
            }, status=401)
        
        # Extract token
        try:
            token_string = auth_header.split(' ', 1)[1].strip()
        except IndexError:
            logger.warning(f"❌ No token after Bearer for: {path}")
            return JsonResponse({
                'error': 'Invalid Authorization header format'
            }, status=401)
        
        # Validate token
        try:
            token = AccessToken.objects.select_related('user').get(token=token_string)
            
            if not token.is_valid():
                logger.warning(f"❌ Expired/revoked token for: {path}")
                return JsonResponse({
                    'error': 'Token expired or revoked'
                }, status=401)
            
            # Success - attach user
            request.user = token.user
            request.auth_token = token
            
            logger.info(f"✅ Authenticated {request.user.email} → {path}")
            return None
            
        except AccessToken.DoesNotExist:
            logger.warning(f"❌ Invalid token for: {path} (token: {token_string[:20]}...)")
            return JsonResponse({
                'error': 'Invalid token'
            }, status=401)
        except Exception as e:
            logger.error(f"❌ Middleware error: {str(e)}", exc_info=True)
            return JsonResponse({
                'error': 'Internal server error'
            }, status=500)