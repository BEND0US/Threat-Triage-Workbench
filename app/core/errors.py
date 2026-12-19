"""Errors that are safe to show to the user."""


class TriageError(Exception):
    """Base class. Messages must never contain sample content."""


class InputError(TriageError):
    """The input cannot be accepted (missing, wrong kind, empty)."""


class LimitExceededError(TriageError):
    """A configured size or time limit was exceeded."""


class AnalysisError(TriageError):
    """The analyzer could not process the input."""
