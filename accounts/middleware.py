# accounts/middleware.py

from django.utils.deprecation import MiddlewareMixin
from django.http import JsonResponse
from .models import AccessToken


class TokenAuthenticationMiddleware(MiddlewareMixin):
    """Custom token authentication middleware"""
    
    PUBLIC_PATHS = [
        '/api/auth/login/',
        '/api/auth/register/',
        '/api/auth/oauth/',
        '/api/auth/refresh/',
        '/api/auth/debug/',
        '/admin/',
        '/static/',
        '/media/',
    ]
    
    def process_request(self, request):
        # Skip public paths
        if any(request.path.startswith(path) for path in self.PUBLIC_PATHS):
            return None
        
        # Extract token
        auth_header = request.META.get('HTTP_AUTHORIZATION', '')
        
        if not auth_header.startswith('Bearer '):
            return JsonResponse({
                'error': 'Authentication required',
                'detail': 'Missing Authorization header'
            }, status=401)
        
        token_string = auth_header.split(' ')[1].strip()
        
        # Validate token
        try:
            token = AccessToken.objects.select_related('user').get(token=token_string)
            
            if not token.is_valid():
                return JsonResponse({
                    'error': 'Token expired or revoked'
                }, status=401)
            
            # Attach user to request
            request.user = token.user
            request.auth_token = token
            
            # Update last used
            token.update_last_used()
            
            return None
            
        except AccessToken.DoesNotExist:
            return JsonResponse({
                'error': 'Invalid token'
            }, status=401)