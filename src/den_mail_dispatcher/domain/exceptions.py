"""Pure domain exceptions mapped to RFC 9457 ProblemDetails."""


class MailDomainError(Exception):
    def __init__(self, message: str, status_code: int = 400, code: str = "mail_domain_error") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


class ValidationDomainError(MailDomainError):
    def __init__(self, message: str, code: str = "validation_error") -> None:
        super().__init__(message, status_code=400, code=code)


class UnauthorizedDomainError(MailDomainError):
    def __init__(self, message: str, status_code: int = 401, code: str = "unauthorized") -> None:
        super().__init__(message, status_code=status_code, code=code)


class ChannelDisabledDomainError(MailDomainError):
    def __init__(self, message: str, code: str = "SMTP_LIVE_SEND_DISABLED") -> None:
        super().__init__(message, status_code=403, code=code)


class NotFoundDomainError(MailDomainError):
    def __init__(self, message: str, code: str = "not_found") -> None:
        super().__init__(message, status_code=404, code=code)


class ConflictDomainError(MailDomainError):
    def __init__(self, message: str, code: str = "idempotency_conflict") -> None:
        super().__init__(message, status_code=409, code=code)


class SemanticValidationDomainError(MailDomainError):
    def __init__(self, message: str, code: str = "unprocessable_entity") -> None:
        super().__init__(message, status_code=422, code=code)


class DeliveryTransportDomainError(MailDomainError):
    def __init__(self, message: str, code: str = "SMTP_DELIVERY_FAILED") -> None:
        super().__init__(message, status_code=502, code=code)
