# accounts/management/commands/cleanup_tokens.py

from django.core.management.base import BaseCommand
from django.utils import timezone
from accounts.models import AccessToken, RefreshToken, OAuthState


class Command(BaseCommand):
    help = 'Delete expired tokens and OAuth states'
    
    def handle(self, *args, **options):
        now = timezone.now()
        
        # Delete expired access tokens
        deleted_access = AccessToken.objects.filter(expires_at__lt=now).delete()[0]
        
        # Delete expired refresh tokens
        deleted_refresh = RefreshToken.objects.filter(expires_at__lt=now).delete()[0]
        
        # Delete expired OAuth states
        deleted_states = OAuthState.objects.filter(expires_at__lt=now).delete()[0]
        
        self.stdout.write(self.style.SUCCESS(
            f'Cleanup complete:\n'
            f'  - Access tokens: {deleted_access}\n'
            f'  - Refresh tokens: {deleted_refresh}\n'
            f'  - OAuth states: {deleted_states}'
        ))