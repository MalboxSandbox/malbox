"""Exceptions a plugin raises to the SDK."""

from malbox_plugin_sdk._native import _FAILURE_CODES


class TaskError(Exception):
    """Raise it in a handler to fail the task with a failure code."""

    def __init__(self, code, message):
        if code not in _FAILURE_CODES:
            raise ValueError(
                f"unknown failure code {code!r}; expected one of: {', '.join(_FAILURE_CODES)}"
            )
        super().__init__(code, message)
        self.code = code
        self.message = message

    def __str__(self):
        return self.message
