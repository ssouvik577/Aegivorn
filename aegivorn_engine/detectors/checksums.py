"""Check digits of identifiers. They remove most false matches on plain numbers."""

from __future__ import annotations

import ipaddress

_VERHOEFF_MULTIPLY = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_PERMUTE = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def digits(value: str) -> str:
    return "".join(char for char in value if char in "0123456789")


def luhn(value: str) -> bool:
    """Payment cards."""
    number = digits(value)
    total = 0
    for index, char in enumerate(reversed(number)):
        digit = int(char)
        if index % 2:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return bool(number) and total % 10 == 0


def payment_card(value: str) -> bool:
    """Right length for the network that the first digits name, and a valid check digit."""
    number = digits(value)
    if number[:1] == "4":
        length_ok = len(number) in (13, 16, 19)
    elif number[:2] in ("34", "37"):
        length_ok = len(number) == 15
    elif number[:2] in ("36", "38", "39") or number[:3] in (
        "300",
        "301",
        "302",
        "303",
        "304",
        "305",
    ):
        length_ok = len(number) == 14  # Diners Club
    elif number[:2] == "35":
        length_ok = 16 <= len(number) <= 19  # JCB
    elif number[:1] in ("2", "5"):
        length_ok = len(number) == 16
    else:
        length_ok = number[:1] == "6" and 16 <= len(number) <= 19
    return length_ok and luhn(number)


def verhoeff(value: str) -> bool:
    check = 0
    for index, char in enumerate(reversed(digits(value))):
        check = _VERHOEFF_MULTIPLY[check][_VERHOEFF_PERMUTE[index % 8][int(char)]]
    return check == 0


def aadhaar(value: str) -> bool:
    """Twelve digits, not starting with 0 or 1, with a Verhoeff check digit."""
    number = digits(value)
    return len(number) == 12 and number[0] not in "01" and verhoeff(number)


def iban(value: str) -> bool:
    compact = value.replace(" ", "").upper()
    if not 15 <= len(compact) <= 34 or not compact.isalnum():
        return False
    rearranged = compact[4:] + compact[:4]
    return int("".join(str(int(char, 36)) for char in rearranged)) % 97 == 1


def us_social_security(value: str) -> bool:
    number = digits(value)
    return (
        len(number) == 9
        and number[:3] not in ("000", "666")
        and number[0] != "9"
        and number[3:5] != "00"
        and number[5:] != "0000"
    )


def ip_address(value: str) -> bool:
    """Valid, and neither loopback nor unspecified, which identify nobody."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (address.is_loopback or address.is_unspecified)
