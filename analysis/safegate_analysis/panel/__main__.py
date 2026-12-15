"""Управление пользователями веб-панели.

    python -m safegate_analysis.panel adduser admin --role admin       # пароль спросит
    python -m safegate_analysis.panel adduser auditor1 --role auditor
    python -m safegate_analysis.panel users

Повторный adduser для существующего имени меняет пароль и роль.
"""

from __future__ import annotations

import argparse
import getpass
import sys

from safegate_analysis.config import db_url
from safegate_analysis.panel.auth import ROLES, UserStore


def main() -> None:
    ap = argparse.ArgumentParser(prog="safegate_analysis.panel")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("adduser")
    a.add_argument("username")
    a.add_argument("--role", choices=ROLES, required=True)
    sub.add_parser("users")
    args = ap.parse_args()
    store = UserStore(db_url())
    if args.cmd == "adduser":
        p1 = getpass.getpass("Пароль (не короче 8 символов): ")
        if p1 != getpass.getpass("Повторите пароль: "):
            sys.exit("Пароли не совпадают")
        try:
            store.add(args.username, p1, args.role)
        except ValueError as e:
            sys.exit(str(e))
        print(f"Пользователь {args.username} ({args.role}) сохранён")
    else:
        for u in store.list():
            print(f"{u['username']:20} {u['role']}")


if __name__ == "__main__":
    main()
