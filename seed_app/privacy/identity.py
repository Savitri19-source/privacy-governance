"""Pure deterministic identity resolution, masking, and sensitivity keyword helpers."""

from dataclasses import dataclass
import re

_PHONE_REGEX = re.compile(r"(?<!\d)(?:(?:\+?91[\s\-]?)|0)?\d{5}[\s\-]?\d{5}(?!\d)")
_EMAIL_REGEX = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

# KEYWORD HEURISTIC: small fixed keyword list for sensitivity hints (not a classifier).
_HEALTH_KEYWORDS_RE = re.compile(
    r"\b(?:unwell|sick|ill|hospital|medicine|doctor|pregnant|surgery)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class IdentityProfile:
    user_id: str
    phone10: str | None
    email: str | None
    name: str | None
    address: str | None
    dob_year: str | None


def normalise_phone(value: str | None) -> str | None:
    """Normalise an Indian phone string to 10 digits or return None."""
    if not isinstance(value, str):
        return None
    digits = re.sub(r"\D", "", value)
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    if len(digits) == 10:
        return digits
    return None


def extract_phones(text: str) -> list[tuple[str, str, tuple[int, int]]]:
    """Return list of (raw, normalised_10_digit, (start, end)) for phone numbers in text."""
    if not isinstance(text, str) or not text:
        return []
    results = []
    for match in _PHONE_REGEX.finditer(text):
        raw = match.group(0)
        norm = normalise_phone(raw)
        if norm is not None:
            results.append((raw, norm, match.span()))
    return results


def extract_emails(text: str) -> list[str]:
    """Return lowercased email addresses found in text."""
    if not isinstance(text, str) or not text:
        return []
    return [m.lower() for m in _EMAIL_REGEX.findall(text)]


def build_profile(user_id: str, shop_conn) -> IdentityProfile | None:
    """Read subject identity attributes from the users table in shop.db."""
    row = shop_conn.execute(
        "SELECT id, name, email, phone, dob, address FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if row is None:
        return None
    dob = row["dob"] or ""
    return IdentityProfile(
        user_id=row["id"],
        phone10=normalise_phone(row["phone"]),
        email=row["email"].strip().lower() if row["email"] else None,
        name=row["name"].strip() if row["name"] else None,
        address=row["address"].strip() if row["address"] else None,
        dob_year=dob[:4] if len(dob) >= 4 else None,
    )


def mask_phone(phone: str | None) -> str:
    """Mask a phone number keeping first 2 and last 2 characters."""
    if not phone:
        return "**"
    norm = normalise_phone(phone) or phone
    if len(norm) <= 4:
        return "*" * len(norm)
    return norm[:2] + ("*" * (len(norm) - 4)) + norm[-2:]


def mask_email(email: str | None) -> str:
    """Mask an email keeping first character and domain."""
    if not email or "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    prefix = local[0] if local else "*"
    return f"{prefix}***@{domain}"


def mask_name(name: str | None) -> str:
    """Mask each word of a name to its first letter + '***'."""
    if not name:
        return "***"
    parts = [p for p in name.split() if p]
    return " ".join(p[0] + "***" for p in parts) if parts else "***"


def mask_address(address: str | None) -> str:
    """Mask an address keeping at most the first 3 characters."""
    if not address:
        return "***"
    if len(address) <= 3:
        return "***"
    return address[:3] + "***"


def mask_text(text: str, profile: IdentityProfile, max_len: int = 80) -> str:
    """Mask any occurrences of profile identifiers in text and truncate to max_len."""
    if not isinstance(text, str):
        text = str(text)
    masked = text

    # Mask any phone numbers (all formats)
    for raw, norm, _ in sorted(extract_phones(masked), key=lambda x: x[2][0], reverse=True):
        if profile.phone10 and norm == profile.phone10:
            rep = mask_phone(norm)
        else:
            rep = mask_phone(norm)
        start, end = _
        masked = masked[:start] + rep + masked[end:]

    if profile.email:
        masked = re.sub(re.escape(profile.email), mask_email(profile.email), masked, flags=re.IGNORECASE)
    if profile.name:
        masked = re.sub(re.escape(profile.name), mask_name(profile.name), masked, flags=re.IGNORECASE)
    if profile.address:
        masked = re.sub(re.escape(profile.address), mask_address(profile.address), masked, flags=re.IGNORECASE)

    if len(masked) > max_len:
        return masked[: max_len - 3] + "..."
    return masked


def detect_sensitivity_hint(text: str | None) -> str | None:
    """KEYWORD HEURISTIC: detect possible health-related keywords in text."""
    if not isinstance(text, str) or not text:
        return None
    if _HEALTH_KEYWORDS_RE.search(text):
        return "possible_health_info"
    return None
