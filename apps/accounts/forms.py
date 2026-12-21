from collections.abc import Iterator

from django.contrib.auth.forms import PasswordResetForm as DjangoPasswordResetForm

from apps.accounts.models import User


class PasswordResetForm(DjangoPasswordResetForm):
    def get_users(self, email: str) -> Iterator[User]:
        """Include accounts that have no password yet.

        Django skips them because elsewhere that marks an externally managed
        login. Here it marks an invitation that was never completed, and this is
        how its owner obtains a new link once the first has expired.
        """
        return User.objects.filter(
            email=User.objects.normalize_email(email), is_active=True
        ).iterator()
