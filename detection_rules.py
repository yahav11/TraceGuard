import re


def detect_sql_injection(decoded: str) -> bool:
    """
    Detect suspicious SQL patterns in decoded input.

    Args:
        decoded (str): Decoded request target.

    Returns:
        bool: True if a suspicious pattern is detected,
              otherwise False.

    Limitations:
        Signature-based detection may produce false
        positives and false negatives.
    """
    if not decoded:
        return False

    decoded = decoded.lower()

    patterns = [
        r"\bselect\s+\*\s+from\b",
        r"\binsert\s+into\b",
        r"\bdelete\s+from\b"
    ]

    for pattern in patterns:
        if re.search(pattern, decoded):
            return True

    return False


def detect_xss(decoded: str) -> bool:
    """
    Detect suspicious XSS patterns in decoded input.

    Args:
        decoded (str): Decoded request target.

    Returns:
        bool: True if a suspicious pattern is detected,
              otherwise False.

    Limitations:
        Signature-based detection may produce false
        positives and false negatives.
        Detection does not confirm successful XSS execution.
    """
    if not decoded:
        return False

    decoded = decoded.lower()

    patterns = [
        r"<script\b",
        r"<[a-z][^<>]*\s+onerror\s*=",
        r"\bjavascript\s*:"
    ]

    for pattern in patterns:
        if re.search(pattern, decoded):
            return True

    return False

def detect_path_traversal(decoded):
    patterns = ["../", "..;", "..\\"]

    for pattern in patterns:
        if pattern in decoded:
            return True

    return False

def detect_command_injection(decoded: str) -> bool:
    """
    Detect suspicious operating system command patterns.
    """
    if not decoded:
        return False

    patterns = [
        r"(?:;|&&|\|\|)\s*(?:whoami|id|ls|pwd)\b",
        r"\$\(",
        r"`[^`]+`"
    ]

    return any(
        re.search(pattern, decoded, re.IGNORECASE)
        for pattern in patterns
    )