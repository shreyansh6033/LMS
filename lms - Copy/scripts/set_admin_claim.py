import argparse
import os
import sys

import firebase_admin
from firebase_admin import auth, credentials


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Set Firebase custom claim admin=true for a user."
    )
    parser.add_argument(
        "--credentials",
        help="Path to Firebase service account JSON. Defaults to FIREBASE_CREDENTIALS.",
    )
    parser.add_argument(
        "--email",
        required=True,
        help="Admin user email (must already exist in Firebase Auth).",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    credentials_path = args.credentials or os.environ.get("FIREBASE_CREDENTIALS")
    if not credentials_path:
        print("Missing credentials. Provide --credentials or set FIREBASE_CREDENTIALS.")
        return 1

    cred = credentials.Certificate(credentials_path)
    firebase_admin.initialize_app(cred)

    try:
        user = auth.get_user_by_email(args.email)
    except Exception as exc:
        print(f"Could not find user by email: {exc}")
        return 1

    auth.set_custom_user_claims(user.uid, {"admin": True})
    print(f"Admin claim set for {user.email} (uid: {user.uid}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
