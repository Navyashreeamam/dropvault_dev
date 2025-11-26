# accounts/serializers.py

from rest_framework import serializers
from .models import User
from django.contrib.auth import get_user_model

User = get_user_model()

class UserSerializer(serializers.ModelSerializer):
    """User data serializer"""
    
    class Meta:
        model = User
        fields = [
            'id',
            'email',
            'username',
            'oauth_provider',
            'email_verified',
            'avatar_url',
            'created_at',
            'last_login_at',
        ]
        read_only_fields = fields


class RegisterSerializer(serializers.Serializer):
    """Registration input validator"""
    email = serializers.EmailField(required=True)
    password = serializers.CharField(required=True, min_length=8)
    username = serializers.CharField(required=False, max_length=150)


class LoginSerializer(serializers.Serializer):
    """Login input validator"""
    email = serializers.EmailField(required=True)
    password = serializers.CharField(required=True)