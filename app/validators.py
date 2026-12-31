import re

# Verhoeff algorithm tables for Aadhaar checksum validation
_D_TABLE = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]

_P_TABLE = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]

KNOWN_UPI_HANDLES = {
    "okhdfcbank", "okicici", "okaxis", "oksbi", "ybl", "ibl", "axl",
    "paytm", "ptyes", "ptaxis", "pthdfc", "ptsbi", "upi", "apl",
    "rapl", "icici", "hdfcbank", "sbi", "axisbank", "kotak", "indus",
    "fbl", "federal", "barodampay", "cbin", "pnb", "boi", "cnrb",
    "jupiteraxis", "sliceaxis", "fam", "fampay", "freecharge", "ikwik",
    "mobikwik", "airtel", "airtelpaymentsbank", "jio", "postbank",
    "naviaxis", "superyes", "pingpay", "mahb", "dbs", "hsbc", "idfc",
}

PAN_REGEX = re.compile(r"^[A-Z]{3}[ABCFGHLJPTF][A-Z][0-9]{4}[A-Z]$")


def is_valid_verhoeff(num_str: str) -> bool:
    """Validate a 12-digit string using the Verhoeff checksum algorithm."""
    if not num_str.isdigit() or len(num_str) != 12:
        return False
    if num_str[0] not in "23456789":
        return False

    c = 0
    for i, item in enumerate(reversed(num_str)):
        c = _D_TABLE[c][_P_TABLE[i % 8][int(item)]]
    return c == 0


def is_valid_pan(pan: str) -> bool:
    """Validate Indian PAN format (10 alphanumeric chars, valid holder code)."""
    return bool(PAN_REGEX.match(pan.upper().replace(" ", "")))


def is_valid_upi(upi: str) -> bool:
    """Check if a candidate string matches a known Indian UPI PSP handle."""
    if "@" not in upi:
        return False
    handle = upi.split("@", 1)[1].lower().strip(".,;:!?)")
    return handle in KNOWN_UPI_HANDLES


def is_valid_indian_phone(digits: str) -> bool:
    """Validate a normalized Indian mobile number (10 digits starting with 6-9)."""
    if digits.startswith("91") and len(digits) == 12:
        digits = digits[2:]
    elif digits.startswith("0") and len(digits) == 11:
        digits = digits[1:]
    return len(digits) == 10 and digits[0] in "6789" and digits.isdigit()