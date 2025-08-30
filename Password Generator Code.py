import argparse
import math
import secrets
import string
from typing import List, Tuple

SIMILAR_CHARS = set("l1I0O")

def build_charsets(include_lower: bool, include_upper: bool, include_digits: bool, include_symbols: bool, exclude_similar: bool):
    lower = set(string.ascii_lowercase) if include_lower else set()
    upper = set(string.ascii_uppercase) if include_upper else set()
    digits = set(string.digits) if include_digits else set()
    # A conservative, widely acceptable symbol set
    symbols = set("!@#$%^&*()-_=+[]{};:,.?") if include_symbols else set()

    if exclude_similar:
        lower -= SIMILAR_CHARS
        upper -= SIMILAR_CHARS
        digits -= SIMILAR_CHARS

    return lower, upper, digits, symbols

def ensure_at_least_one_from_each(selected_sets: List[set]) -> List[str]:
    chars = []
    for s in selected_sets:
        if s:
            chars.append(secrets.choice(tuple(s)))
    return chars

def generate_password(length: int, include_lower: bool, include_upper: bool, include_digits: bool, include_symbols: bool, exclude_similar: bool) -> str:
    if length < 4:
        raise ValueError("Length should be >= 4 for a secure password.")
    lower, upper, digits, symbols = build_charsets(include_lower, include_upper, include_digits, include_symbols, exclude_similar)
    selected_sets = [lower, upper, digits, symbols]
    pool = set().union(*selected_sets)

    if not pool:
        raise ValueError("Character pool is empty. Enable at least one character set.")

    # Start with one guaranteed char from each enabled set
    password_chars = ensure_at_least_one_from_each(selected_sets)

    if len(password_chars) > length:
        raise ValueError("Length too small for the selected character set guarantees. Increase length.")

    # Fill the rest from the pool
    while len(password_chars) < length:
        password_chars.append(secrets.choice(tuple(pool)))

    # Shuffle using a secure method
    for i in range(len(password_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

    return "".join(password_chars)

def estimate_entropy_bits(length: int, pool_size: int) -> float:
    if pool_size <= 1:
        return 0.0
    return length * math.log2(pool_size)

def strength_label(entropy_bits: float) -> str:
    # Simple heuristic thresholds
    if entropy_bits < 40:
        return "Weak"
    elif entropy_bits < 60:
        return "Moderate"
    elif entropy_bits < 80:
        return "Strong"
    else:
        return "Very Strong"

def main():
    parser = argparse.ArgumentParser(description="Generate strong, customizable passwords.")
    parser.add_argument("--length", type=int, default=16, help="Length of each password (default: 16)")
    parser.add_argument("--count", type=int, default=1, help="How many passwords to generate (default: 1)")

    parser.add_argument("--no-lower", action="store_true", help="Exclude lowercase letters")
    parser.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters")
    parser.add_argument("--no-digits", action="store_true", help="Exclude digits")
    parser.add_argument("--no-symbols", action="store_true", help="Exclude symbols")

    parser.add_argument("--exclude-similar", action="store_true", help="Exclude similar-looking characters like l,1,I,0,O")

    args = parser.parse_args()

    include_lower = not args.no_lower
    include_upper = not args.no_upper
    include_digits = not args.no_digits
    include_symbols = not args.no_symbols

    # Build the pool once to estimate entropy
    lower, upper, digits, symbols = build_charsets(include_lower, include_upper, include_digits, include_symbols, args.exclude_similar)
    pool = set().union(lower, upper, digits, symbols)
    pool_size = len(pool)

    if pool_size == 0:
        parser.error("Character pool is empty. Enable at least one character set.")

    # Generate passwords
    for _ in range(args.count):
        pwd = generate_password(
            length=args.length,
            include_lower=include_lower,
            include_upper=include_upper,
            include_digits=include_digits,
            include_symbols=include_symbols,
            exclude_similar=args.exclude_similar
        )
        entropy = estimate_entropy_bits(args.length, pool_size)
        label = strength_label(entropy)
        print(f"{pwd}    (Entropy≈{entropy:.1f} bits, {label})")

if __name__ == "__main__":
    main()
