"""Offline password strength analysis + optional leak check (Have I Been Pwned, k-anonymity).
The password itself is never stored or logged and never leaves this PC: for the leak check only the
first 5 characters of its SHA-1 hash are sent."""
import hashlib
import math
import re
import secrets
import string
import urllib.request
from pathlib import Path

_COMMON = None
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "qazwsxedc"]
LEET = str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i", "+": "t"})
GUESSES_PER_SECOND = 1e10  # fast offline attack on a leaked, weakly hashed password
LABELS = ["Very weak", "Weak", "Okay", "Strong", "Very strong"]


def _common():
    global _COMMON
    if _COMMON is None:
        f = Path(__file__).with_name("common_passwords.txt")
        _COMMON = {w.strip().lower() for w in f.read_text(encoding="utf-8").splitlines() if w.strip()}
    return _COMMON


def humanize(seconds):
    if seconds < 1:
        return "instantly"
    for limit, unit in ((60, "second"), (3600, "minute"), (86400, "hour"), (86400 * 30, "day"),
                        (86400 * 365, "month")):
        if seconds < limit:
            div = {"second": 1, "minute": 60, "hour": 3600, "day": 86400, "month": 86400 * 30}[unit]
            n = max(1, int(seconds / div))
            return f"about {n} {unit}{'s' if n != 1 else ''}"
    years = seconds / (86400 * 365)
    if years < 100:
        return f"about {int(years)} year{'s' if int(years) != 1 else ''}"
    if years < 1e6:
        return "centuries"
    if years < 1e9:
        return "millions of years"
    return "billions of years"


def _pool(pw):
    pool = 0
    if re.search(r"[a-z]", pw): pool += 26
    if re.search(r"[A-Z]", pw): pool += 26
    if re.search(r"\d", pw): pool += 10
    if re.search(r"[^\w\s]|_", pw): pool += 33
    if re.search(r"\s", pw): pool += 1
    if re.search(r"[^\x00-\x7f]", pw): pool += 100
    return max(pool, 1)


def _pattern_penalty(pw):
    """Characters that add (almost) no security: sequences, repeats, keyboard walks."""
    low = pw.lower()
    penalty, notes = 0, []
    run = 1
    for i in range(1, len(low)):
        d = ord(low[i]) - ord(low[i - 1])
        if d in (1, -1) and (i == 1 or d == ord(low[i - 1]) - ord(low[i - 2])):
            run += 1
        else:
            if run >= 3:
                penalty += run - 1; notes.append("sequence")
            run = 1
    if run >= 3:
        penalty += run - 1; notes.append("sequence")
    for m in re.finditer(r"(.)\1{2,}", low):
        penalty += len(m.group()) - 1; notes.append("repeat")
    for row in KEYBOARD_ROWS:
        for n in range(len(row) - 3 + 1):
            for L in range(6, 3, -1):
                seg = row[n:n + L]
                if len(seg) == L and (seg in low or seg[::-1] in low):
                    penalty += L - 1; notes.append("keyboard")
                    break
    return min(penalty, len(pw) - 1), sorted(set(notes))


def _is_common(pw):
    c = _common()
    low = pw.lower()
    variants = {low, low.translate(LEET), low.translate(LEET).replace("1", "i"), low.replace("1", "l")}
    base = re.sub(r"[\d\W_]+$", "", low) or low
    variants |= {base, base.translate(LEET)}
    if any(v in c for v in variants):
        return True
    return any(len(w) >= 6 and w in low and len(low) <= len(w) + 4 for w in c)


def breach_count(pw, timeout=5):
    """Return number of times the password appears in known leaks, 0 if never, None if the check failed."""
    sha = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha[:5], sha[5:]
    req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{prefix}",
                                 headers={"User-Agent": "CyberForensicTriage", "Add-Padding": "true"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            for line in r.read().decode("utf-8", "replace").splitlines():
                h, _, cnt = line.partition(":")
                if h.strip() == suffix:
                    return int(cnt.strip() or 0)
        return 0
    except Exception:
        return None


def analyze_password(pw, check_breach=False, _breach_fn=None):
    if not pw:
        raise ValueError("Please type a password to check.")
    pw = pw[:256]
    n = len(pw)
    pool = _pool(pw)
    penalty, notes = _pattern_penalty(pw)
    eff_len = max(1, n - penalty)
    entropy = eff_len * math.log2(pool)
    common = _is_common(pw)
    classes = {"lowercase": bool(re.search(r"[a-z]", pw)), "uppercase": bool(re.search(r"[A-Z]", pw)),
               "numbers": bool(re.search(r"\d", pw)), "symbols": bool(re.search(r"[^\w\s]|_", pw))}
    if re.fullmatch(r"[A-Za-z ]+", pw):  # words/letters only: humans pick predictable letters
        entropy = min(entropy, eff_len * (2.5 if pw == pw.lower() else 3.0))
    if re.fullmatch(r"(19|20)\d{2}", re.sub(r"\D", "", pw)) and re.sub(r"\D", "", pw) == pw:
        entropy = min(entropy, 12)
    if common:
        entropy = min(entropy, 15)

    score = 0 if entropy < 28 else 1 if entropy < 36 else 2 if entropy < 60 else 3 if entropy < 80 else 4
    if n < 8:
        score = min(score, 1)
    if n < 12:
        score = min(score, 2)

    breached = None
    if check_breach:
        breached = (_breach_fn or breach_count)(pw)
        if breached:
            score = 0
    seconds = (2 ** max(entropy - 1, 0)) / GUESSES_PER_SECOND if not common else 0
    if breached:
        seconds = 0

    good, bad, tips = [], [], []
    if n >= 14: good.append(f"Nice and long ({n} characters).")
    elif n >= 12: good.append(f"Good length ({n} characters).")
    else: bad.append(f"Only {n} characters. Longer is stronger.")
    if sum(classes.values()) >= 3: good.append("Mixes different kinds of characters.")
    else: bad.append("Uses only a few kinds of characters.")
    if common: bad.append("This is (or is based on) a very common password that attackers try first.")
    if "sequence" in notes: bad.append("Contains an easy sequence like 1234 or abcd.")
    if "repeat" in notes: bad.append("Repeats the same character several times.")
    if "keyboard" in notes: bad.append("Contains a keyboard pattern like qwerty.")
    if breached: bad.append(f"It has appeared {breached:,} times in known data leaks. Never use it again.")
    elif breached == 0: good.append("Not found in known data leaks.")
    elif check_breach: tips.append("Could not reach the leak database (no internet?). The strength check above still works.")
    if n < 12: tips.append("Use at least 12 characters, 16 or more is even better.")
    if not classes["symbols"] or not classes["uppercase"]:
        tips.append("Add capital letters, numbers and symbols, or just make it longer.")
    tips.append("Best idea: a password manager with a random password, or 4 to 5 unrelated words joined together.")
    tips.append("Use a different password for every important account (email, bank, social media).")

    level = "High" if score <= 1 else "Medium" if score == 2 else "Low"
    return {
        "length": n, "score": score, "label": LABELS[score], "level": level,
        "entropy_bits": round(entropy, 1), "crack_time": humanize(seconds),
        "crack_note": "Estimated for a fast offline attack (10 billion guesses per second).",
        "classes": classes, "common": common, "breached": breached,
        "good": good, "bad": bad, "tips": tips,
    }


def generate_password(length=16):
    length = max(12, min(int(length), 64))
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+?"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw) and any(c in "!@#$%^&*()-_=+?" for c in pw)):
            return pw
