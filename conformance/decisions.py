"""Compare JSON decisions by Rego value, preserving every decimal digit."""

from decimal import Decimal
import json
import re

UNDEFINED = object()
EVAL_ERROR = re.compile(r"(?:(?:test-\d+\.rego|query):\d+: )?(eval_\w+): ")


def decode(text):
    return json.loads(text, parse_float=Decimal, parse_int=Decimal)


def canonical(value, unordered=False, *, source=False):
    if value is UNDEFINED:
        return "undefined"
    if isinstance(value, Decimal):
        # Rego has one number type. Decimal.normalize() would round to the
        # active precision, so strip only insignificant fractional zeros.
        if not value.is_finite():
            raise ValueError("Non-finite JSON number")
        if source:
            return str(value)
        if not value:
            return "0"
        text = format(value, "f")
        return text.rstrip("0").rstrip(".") if "." in text else text
    if isinstance(value, list):
        parts = [canonical(item, source=source) for item in value]
        if unordered:
            parts.sort()
        return "[" + ",".join(parts) + "]"
    if isinstance(value, dict):
        fields = [json.dumps(key) + ":" + canonical(value[key], source=source)
                  for key in (value if source else sorted(value))]
        return "{" + ",".join(fields) + "}"
    return json.dumps(value, allow_nan=False)


def matches_error(diagnostic, code, message):
    """A failed command alone is never evidence of a conforming error."""
    match = EVAL_ERROR.match(diagnostic)
    return bool(match and (code or message) and (not code or match[1] == code)
                and (not message or message in diagnostic))
