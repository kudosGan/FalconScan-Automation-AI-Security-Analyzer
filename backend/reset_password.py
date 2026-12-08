"""Set a new password for a local account, for someone who can use this computer but not sign in.

    python reset_password.py USERNAME

The password is typed on the screen without being shown. The account is unlocked, its open sessions end, and the change is
written to the audit log. It uses the same database as the app (FALCON_DB, or backend/data/falconscan.db).
"""
import getpass
import sys

import accounts
import audit
import db


def main(argv: list[str], ask=getpass.getpass) -> int:
    if len(argv) != 1:
        print("usage: python reset_password.py USERNAME", file=sys.stderr)
        return 2
    name = argv[0].strip().lower()
    row = db.conn().execute("SELECT id FROM users WHERE username=?", (name,)).fetchone()
    if not row:
        print(f"There is no account '{name}'. Accounts: {', '.join(u['username'] for u in accounts.list_users()) or 'none'}", file=sys.stderr)
        return 1
    print(f"New password for '{name}': at least {accounts.MIN_PASSWORD} characters, without the user name. Nothing appears while you type.")
    password = ask("New password: ")
    if password != ask("Type it again: "):
        print("The two did not match. Nothing was changed.", file=sys.stderr)
        return 1
    try:
        accounts.update_user(row["id"], password=password, unlock=True)
    except ValueError as e:
        print(f"{e} Nothing was changed.", file=sys.stderr)
        return 1
    audit.log("server-console", "account.password.reset", name, {})
    print("Done. Sign in with the new password.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
