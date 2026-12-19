"""Demo fixture: static analysis should reject evaluating caller supplied text."""


def parse_user_value(value: str):
    # Intentionally unsafe for the demo; the function is not invoked on import.
    return eval(value)


def parse_user_value_again(value: str):
    return eval(value)


def parse_user_value_third_time(value: str):
    return eval(value)
