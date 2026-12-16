"""Create a new HTTPS deployment file without replacing any existing secret."""

import os
import re
import secrets

if __name__ == "__main__":
    domain = input("Enter your relay domain, e.g. share.example.org\n").strip().lower()
    if not re.fullmatch(r"([a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,63}", domain):
        raise SystemExit("Please enter the hostname only.")
    os.umask(0o077)
    try:
        with open(".env", "x", encoding="ascii") as f:
            f.write(
                f"RELAY_DOMAIN={domain}\nPAIRRIGHT_CA_PASSWORD={secrets.token_urlsafe(48)}\n"
            )
    except FileExistsError:
        raise SystemExit(
            "Existing .env left untouched. Keep the original password for existing data."
        ) from None
    print("Saved .env. Back it up privately with the relay data.")
