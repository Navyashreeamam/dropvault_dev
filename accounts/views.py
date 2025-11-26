# accounts/views.py

from django.shortcuts import render, redirect
from django.views.decorators.csrf import csrf_exempt
from django.utils.decorators import method_decorator
from django.conf import settings
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError

from rest_framework import status
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import AllowAny

from .models import User, AccessToken, RefreshToken, OAuthState
from .serializers import UserSerializer, LoginSerializer, RegisterSerializer
from .utils import OAuthClient


# ==================== SIMPLE TOKEN AUTH ====================

class RegisterView(APIView):
    """User registration with email/password"""
    permission_classes = [AllowAny]
    
    @method_decorator(csrf_exempt)
    def dispatch(self, *args, **kwargs):
        return super().dispatch(*args, **kwargs)
    
    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        
        if not serializer.is_valid():
            return Response({
                'error': 'Validation failed',
                'details': serializer.errors
            }, status=status.HTTP_400_BAD_REQUEST)
        
        email = serializer.validated_data['email']
        password = serializer.validated_data['password']
        username = serializer.validated_data.get('username', email.split('@')[0])
        
        # Check if user exists
        if User.objects.filter(email=email).exists():
            return Response({
                'error': 'Email already registered'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Validate password strength
        try:
            validate_password(password)
        except ValidationError as e:
            return Response({
                'error': 'Weak password',
                'details': list(e.messages)
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Create user
        user = User.objects.create_user(
            username=username,
            email=email,
            password=password,
            oauth_provider='email'
        )
        
        # Generate tokens
        access_token = AccessToken.create_for_user(user, request)
        refresh_token = RefreshToken.create_for_user(user, access_token)
        
        return Response({
            'message': 'Registration successful',
            'user': UserSerializer(user).data,
            'tokens': {
                'access_token': access_token.token,
                'refresh_token': refresh_token.token,
                'expires_in': int(settings.AUTH_SETTINGS['ACCESS_TOKEN_LIFETIME'].total_seconds()),
            }
        }, status=status.HTTP_201_CREATED)


class LoginView(APIView):
    """User login with email/password"""
    permission_classes = [AllowAny]
    
    @method_decorator(csrf_exempt)
    def dispatch(self, *args, **kwargs):
        return super().dispatch(*args, **kwargs)
    
    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        
        if not serializer.is_valid():
            return Response({
                'error': 'Validation failed',
                'details': serializer.errors
            }, status=status.HTTP_400_BAD_REQUEST)
        
        email = serializer.validated_data['email']
        password = serializer.validated_data['password']
        
        # Find user
        try:
            user = User.objects.get(email=email)
        except User.DoesNotExist:
            return Response({
                'error': 'Invalid credentials'
            }, status=status.HTTP_401_UNAUTHORIZED)
        
        # Check if OAuth user trying to login with password
        if user.oauth_provider != 'email':
            return Response({
                'error': f'This account uses {user.oauth_provider} login',
                'detail': f'Please use "Login with {user.oauth_provider.title()}" button'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Verify password
        if not user.check_password(password):
            return Response({
                'error': 'Invalid credentials'
            }, status=status.HTTP_401_UNAUTHORIZED)
        
        # Check if account is active
        if not user.is_active:
            return Response({
                'error': 'Account is disabled'
            }, status=status.HTTP_403_FORBIDDEN)
        
        # Generate tokens
        access_token = AccessToken.create_for_user(user, request)
        refresh_token = RefreshToken.create_for_user(user, access_token)
        
        # Update last login
        user.update_last_login()
        
        return Response({
            'message': 'Login successful',
            'user': UserSerializer(user).data,
            'tokens': {
                'access_token': access_token.token,
                'refresh_token': refresh_token.token,
                'expires_in': int(settings.AUTH_SETTINGS['ACCESS_TOKEN_LIFETIME'].total_seconds()),
            }
        }, status=status.HTTP_200_OK)


class LogoutView(APIView):
    """Revoke current access token"""
    permission_classes = []  # Middleware handles auth
    
    def post(self, request):
        if hasattr(request, 'auth_token'):
            request.auth_token.revoke()
            return Response({
                'message': 'Logout successful'
            }, status=status.HTTP_200_OK)
        
        return Response({
            'error': 'No active token'
        }, status=status.HTTP_400_BAD_REQUEST)


class RefreshTokenView(APIView):
    """Get new access token using refresh token"""
    permission_classes = [AllowAny]
    
    @method_decorator(csrf_exempt)
    def dispatch(self, *args, **kwargs):
        return super().dispatch(*args, **kwargs)
    
    def post(self, request):
        refresh_token_string = request.data.get('refresh_token')
        
        if not refresh_token_string:
            return Response({
                'error': 'refresh_token required'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        try:
            refresh_token = RefreshToken.objects.select_related('user').get(
                token=refresh_token_string
            )
            
            if not refresh_token.is_valid():
                return Response({
                    'error': 'Refresh token expired'
                }, status=status.HTTP_401_UNAUTHORIZED)
            
            # Generate new access token
            access_token = AccessToken.create_for_user(refresh_token.user, request)
            
            return Response({
                'access_token': access_token.token,
                'expires_in': int(settings.AUTH_SETTINGS['ACCESS_TOKEN_LIFETIME'].total_seconds()),
            }, status=status.HTTP_200_OK)
            
        except RefreshToken.DoesNotExist:
            return Response({
                'error': 'Invalid refresh token'
            }, status=status.HTTP_401_UNAUTHORIZED)


# ==================== OAUTH 2.0 ====================

class OAuthLoginView(APIView):
    """Initiate OAuth login flow"""
    permission_classes = [AllowAny]
    
    def get(self, request, provider):
        if provider not in settings.OAUTH_PROVIDERS:
            return Response({
                'error': f'Unknown provider: {provider}'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Generate state for CSRF protection
        oauth_state = OAuthState.create_state(provider)
        
        # Get authorization URL
        client = OAuthClient(provider)
        auth_url = client.get_authorization_url(oauth_state.state)
        
        # Store state in session
        request.session['oauth_state'] = oauth_state.state
        
        return redirect(auth_url)


class OAuthCallbackView(APIView):
    """Handle OAuth callback"""
    permission_classes = [AllowAny]
    
    def get(self, request, provider):
        code = request.GET.get('code')
        state = request.GET.get('state')
        error = request.GET.get('error')
        
        # Check for errors
        if error:
            return render(request, 'accounts/oauth_callback.html', {
                'success': False,
                'error': f'OAuth error: {error}',
                'provider': provider,
            })
        
        # Validate state
        try:
            oauth_state = OAuthState.objects.get(state=state, provider=provider)
            if not oauth_state.is_valid():
                raise OAuthState.DoesNotExist
        except OAuthState.DoesNotExist:
            return render(request, 'accounts/oauth_callback.html', {
                'success': False,
                'error': 'Invalid or expired state',
                'provider': provider,
            })
        
        # Delete used state
        oauth_state.delete()
        
        try:
            # Exchange code for token
            client = OAuthClient(provider)
            token_data = client.exchange_code_for_token(code)
            provider_access_token = token_data['access_token']
            
            # Get user info
            user_info = client.get_user_info(provider_access_token)
            
            # Find or create user
            user, created = User.objects.get_or_create(
                oauth_provider=provider,
                oauth_id=user_info['oauth_id'],
                defaults={
                    'email': user_info['email'],
                    'username': user_info['email'].split('@')[0],
                    'email_verified': user_info['email_verified'],
                    'avatar_url': user_info['avatar_url'],
                }
            )
            
            # Update user info
            if not created:
                user.avatar_url = user_info['avatar_url']
                user.save()
            
            # Generate our tokens
            access_token = AccessToken.create_for_user(user, request)
            refresh_token = RefreshToken.create_for_user(user, access_token)
            
            # Update last login
            user.update_last_login()
            
            return render(request, 'accounts/oauth_callback.html', {
                'success': True,
                'provider': provider,
                'user': UserSerializer(user).data,
                'access_token': access_token.token,
                'refresh_token': refresh_token.token,
                'expires_in': int(settings.AUTH_SETTINGS['ACCESS_TOKEN_LIFETIME'].total_seconds()),
            })
            
        except Exception as e:
            return render(request, 'accounts/oauth_callback.html', {
                'success': False,
                'error': str(e),
                'provider': provider,
            })


# ==================== PROTECTED ENDPOINTS ====================

class ProfileView(APIView):
    """Get current user profile"""
    permission_classes = []  # Middleware handles auth
    
    def get(self, request):
        return Response({
            'user': UserSerializer(request.user).data
        })


class DashboardView(APIView):
    """Protected dashboard endpoint"""
    permission_classes = []  # Middleware handles auth
    
    def get(self, request):
        return Response({
            'message': f'Welcome to dashboard, {request.user.email}!',
            'user': UserSerializer(request.user).data,
            'stats': {
                'total_files': 0,
                'total_storage': 0,
            }
        })


# ==================== DEBUG ====================

class DebugAuthView(APIView):
    """Debug authentication (remove in production)"""
    permission_classes = [AllowAny]
    
    def get(self, request):
        return Response({
            'has_user_attr': hasattr(request, 'user'),
            'user_type': type(request.user).__name__,
            'user_id': getattr(request.user, 'id', None),
            'user_email': getattr(request.user, 'email', None),
            'is_authenticated': getattr(request.user, 'is_authenticated', False),
            'has_auth_token': hasattr(request, 'auth_token'),
            'auth_header': request.META.get('HTTP_AUTHORIZATION', 'NOT_FOUND')[:50],
        })