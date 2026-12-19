"""Turkish-aware text normalisation.

Scammers try to evade keyword filters with tricks such as ``e-d3vlet``,
``ŞİFRENİZ``, zero-width characters or Cyrillic look-alike letters.
This module turns a raw message into stable forms the detectors can use.
"""
from __future__ import annotations

import re
import unicodedata

# Turkish has dotted/dotless i, so str.lower() is not enough.
_TR_LOWER = str.maketrans({"I": "ı", "İ": "i"})

# Fold Turkish letters to ASCII so "şifre", "sifre" and "ŞİFRE" all match.
_TR_FOLD = str.maketrans({
    "ç": "c", "ğ": "g", "ı": "i", "ö": "o", "ş": "s", "ü": "u",
    "â": "a", "î": "i", "û": "u",
})

# Common Cyrillic / Greek homoglyphs used in phishing text and domains.
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ո": "n", "ν": "v",
    "α": "a", "ο": "o", "ρ": "p", "τ": "t", "κ": "k",
})

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")

URL_RE = re.compile(
    r"""(?xi)
    (?:https?://|www\.)[^\s<>"']+                                  # explicit links
    |
    \b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+                  # bare domains
      (?:com|net|org|info|biz|xyz|top|icu|click|shop|online|site|live|
         buzz|rest|cfd|sbs|monster|link|app|me|io|co|ly|gl|at|cc|id|
         tr|ru|cn|tk|ml|ga|cf|gq|pw|ws|vip|bet|win|club)
      (?:\.tr)?(?:/[^\s<>"']*)?
    """
)

# Turkish phone numbers in free text: 05xx, +90 5xx, 0850, 444 x xxx, 7-digit 444
PHONE_RE = re.compile(
    r"(?:(?:\+|00)\d{1,3}[\s.-]?)?(?:\(?0?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}|444[\s.-]?\d[\s.-]?\d{3})"
)

AMOUNT_RE = re.compile(r"\b\d{1,3}(?:[.,]\d{3})*(?:[.,]\d{1,2})?\s?(?:tl|try|₺|lira|usd|\$|euro|€)", re.I)
IBAN_RE = re.compile(r"\bTR\s?\d{2}(?:\s?\d{4}){5}\s?\d{2}\b", re.I)


def tr_lower(text: str) -> str:
    return text.translate(_TR_LOWER).lower()


def strip_invisible(text: str) -> str:
    text = _ZERO_WIDTH.sub("", text)
    return unicodedata.normalize("NFKC", text)


def fold(text: str) -> str:
    """Lowercase, remove invisible chars, map homoglyphs and Turkish letters to ASCII."""
    text = strip_invisible(text)
    text = tr_lower(text).translate(_HOMOGLYPHS).translate(_TR_FOLD)
    return text


def deleet_token(token: str) -> str:
    """Only de-leet tokens that mix letters and digits (``d3vlet``), never pure numbers."""
    if re.search(r"[a-z]", token) and re.search(r"[0-9@$]", token):
        return token.translate(_LEET)
    return token


def canonical(text: str) -> str:
    """Folded text with leetspeak undone and spacing collapsed — used by rule signals."""
    folded = fold(text)
    tokens = [deleet_token(t) for t in re.split(r"(\s+)", folded)]
    out = "".join(tokens)
    # "e - d e v l e t" / "e.devlet" -> "edevlet"
    out = re.sub(r"\be[\s.\-_]*d[\s.\-_]*e[\s.\-_]*v[\s.\-_]*l[\s.\-_]*e[\s.\-_]*t\b", "edevlet", out)
    return re.sub(r"\s+", " ", out).strip()


def mask(text: str) -> str:
    """Replace volatile parts (links, phones, money, numbers) with placeholders.

    The masked form is what the ML model and campaign fingerprinting see, so a
    campaign that rotates its link or amount is still recognised as one campaign.
    """
    t = fold(text)
    t = URL_RE.sub(" urltoken ", t)
    t = IBAN_RE.sub(" ibantoken ", t)
    t = AMOUNT_RE.sub(" amounttoken ", t)
    t = PHONE_RE.sub(" phonetoken ", t)
    t = re.sub(r"\d+", " numtoken ", t)
    t = " ".join(deleet_token(tok) for tok in t.split())
    t = re.sub(r"[^\w\s]", " ", t)
    return re.sub(r"\s+", " ", t).strip()


def extract_urls(text: str) -> list[str]:
    seen: list[str] = []
    for m in URL_RE.finditer(strip_invisible(text)):
        url = m.group(0).rstrip(".,;:!?)]}'\"")
        if url and url not in seen:
            seen.append(url)
    return seen


def extract_phones(text: str) -> list[str]:
    found = []
    for m in PHONE_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if len(digits) >= 7 and m.group(0) not in found:
            found.append(m.group(0).strip())
    return found
