"""FastAPI HTTP adapter for den-mail-dispatcher."""

from den_mail_dispatcher.infrastructure.web.app import create_app, get_default_app

__all__ = ["create_app", "get_default_app"]
