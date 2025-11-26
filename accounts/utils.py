# accounts/utils.py

import requests
from django.conf import settings
from rest_framework.views import exception_handler


def custom_exception_handler(exc, context):
    """Custom DRF exception handler"""
    response = exception_handler(exc, context)
    
    if response is not None:
        response.data['status_code'] = response.status_code
    
    return response


class OAuthClient:
    """Generic OAuth 2.0 client"""
    
    def __init__(self, provider):
        self.provider = provider
        self.config = settings.OAUTH_PROVIDERS.get(provider)
        
        if not self.config:
            raise ValueError(f"Unknown OAuth provider: {provider}")
    
    def get_authorization_url(self, state):
        """Generate OAuth authorization URL"""
        params = {
            'client_id': self.config['client_id'],
            'redirect_uri': self.config['redirect_uri'],
            'response_type': 'code',
            'scope': ' '.join(self.config['scopes']),
            'state': state,
        }
        
        # GitHub uses comma-separated scopes
        if self.provider == 'github':
            params['scope'] = ','.join(self.config['scopes'])
        
        query_string = '&'.join(f"{k}={v}" for k, v in params.items())
        return f"{self.config['authorize_url']}?{query_string}"
    
    def exchange_code_for_token(self, code):
        """Exchange authorization code for access token"""
        data = {
            'client_id': self.config['client_id'],
            'client_secret': self.config['client_secret'],
            'code': code,
            'redirect_uri': self.config['redirect_uri'],
            'grant_type': 'authorization_code',
        }
        
        headers = {'Accept': 'application/json'}
        
        response = requests.post(
            self.config['token_url'],
            data=data,
            headers=headers,
            timeout=10
        )
        response.raise_for_status()
        
        return response.json()
    
    def get_user_info(self, access_token):
        """Fetch user information from provider"""
        headers = {
            'Authorization': f'Bearer {access_token}',
            'Accept': 'application/json',
        }
        
        response = requests.get(
            self.config['userinfo_url'],
            headers=headers,
            timeout=10
        )
        response.raise_for_status()
        
        user_data = response.json()
        
        # Normalize user data across providers
        return self._normalize_user_data(user_data, access_token)
    
    def _normalize_user_data(self, data, access_token):
        """Normalize user data from different providers"""
        if self.provider == 'google':
            return {
                'oauth_id': data['id'],
                'email': data['email'],
                'email_verified': data.get('verified_email', False),
                'name': data.get('name', ''),
                'avatar_url': data.get('picture', ''),
            }
        
        elif self.provider == 'github':
            # GitHub may require additional API call for email
            email = data.get('email')
            if not email:
                email = self._get_github_primary_email(access_token)
            
            return {
                'oauth_id': str(data['id']),
                'email': email,
                'email_verified': True,  # GitHub emails are verified
                'name': data.get('name') or data.get('login', ''),
                'avatar_url': data.get('avatar_url', ''),
            }
        
        return {}
    
    def _get_github_primary_email(self, access_token):
        """Get primary email from GitHub (separate API call)"""
        headers = {
            'Authorization': f'Bearer {access_token}',
            'Accept': 'application/json',
        }
        
        response = requests.get(
            'https://api.github.com/user/emails',
            headers=headers,
            timeout=10
        )
        
        if response.ok:
            emails = response.json()
            # Find primary verified email
            for email in emails:
                if email.get('primary') and email.get('verified'):
                    return email['email']
            # Fallback to first verified email
            for email in emails:
                if email.get('verified'):
                    return email['email']
        
        return None