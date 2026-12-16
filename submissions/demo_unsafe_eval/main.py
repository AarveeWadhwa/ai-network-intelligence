"""Demo fixture: static analysis should reject evaluating caller supplied text."""


def parse_user_value(value: str):
    # Intentionally unsafe for the demo; the function is not invoked on import.
    return eval(value)
