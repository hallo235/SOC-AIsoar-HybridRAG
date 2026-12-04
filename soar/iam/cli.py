"""
soar/iam/cli.py
Công cụ dòng lệnh CLI cho Quản trị viên IAM (Identity & Access Management).
Hỗ trợ: init-db, bootstrap, create-user, list-users, list-roles, unlock-user.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

# Ensure UTF-8 output on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

try:
    from tabulate import tabulate
    _HAS_TABULATE = True
except ImportError:
    _HAS_TABULATE = False

    def tabulate(rows, headers=None, tablefmt=None):
        out = []
        if headers:
            out.append(" | ".join(str(h) for h in headers))
            out.append("-" * 60)
        for r in rows:
            out.append(" | ".join(str(c) for c in r))
        return "\n".join(out)

from soar.iam.bootstrap import bootstrap_iam
from soar.iam.db import check_database_connection, engine, get_iam_db, init_db
from soar.iam.models import Role, User
from soar.iam.rbac_service import RBACService


def _prompt_password() -> str:
    password = getpass.getpass("Password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        raise SystemExit("[-] Mật khẩu xác nhận không khớp.")
    return password


def cmd_init_db(args):
    """Khởi tạo schema SQLite hoặc áp dụng migrations cho database server."""
    if engine.dialect.name == "sqlite":
        print("[*] Đang khởi tạo schema IAM SQLite...")
        init_db()
    else:
        from alembic import command
        from alembic.config import Config

        config = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
        print("[*] Đang áp dụng Alembic migrations...")
        command.upgrade(config, "head")
    print("[+] Hoàn tất khởi tạo CSDL.")


def cmd_check_db(args):
    """Kiểm tra kết nối CSDL bằng truy vấn chỉ đọc."""
    result = check_database_connection()
    print(f"[+] Kết nối thành công: backend={result['backend']} database={result['database']}")


def cmd_import_recommendations(args):
    """Idempotently import legacy SQLite recommendations without modifying the source DB."""
    if engine.dialect.name != "postgresql":
        raise SystemExit("[-] Importer yêu cầu PostgreSQL làm database đích.")

    from soar.persistence.store import PostgresRecommendationStore

    result = PostgresRecommendationStore().import_legacy_recommendations(args.source)
    print(
        "[+] Import hoàn tất: "
        f"source_rows={result['source_rows']}, imported={result['imported']}, "
        f"already_present={result['already_present']}, "
        f"audit_records_imported={result['audit_records_imported']}"
    )


def cmd_bootstrap(args):
    """Khởi tạo quyền hạn và vai trò hệ thống; không tạo tài khoản."""
    print("[*] Đang thực thi IAM Bootstrap...")
    success = bootstrap_iam()
    if success:
        print("[+] IAM Bootstrap thành công.")
    else:
        print("[-] IAM Bootstrap thất bại.", file=sys.stderr)
        sys.exit(1)


def cmd_create_user(args):
    """Tạo người dùng mới, nhập password không hiển thị trên dòng lệnh."""
    bootstrap_iam()
    roles = [r.strip().upper() for r in args.roles.split(",") if r.strip()]
    password = _prompt_password()
    with get_iam_db() as db:
        success, err, user = RBACService.create_user(
            db,
            username=args.username,
            email=args.email,
            password=password,
            display_name=args.display_name or args.username,
            role_names=roles,
            must_change_password=not args.skip_must_change_pw,
        )
        if success:
            print(f"[+] Tạo người dùng '{user.username}' (ID: {user.id}) thành công với vai trò: {roles}")
        else:
            print(f"[-] Lỗi tạo người dùng: {err}", file=sys.stderr)
            sys.exit(1)


def cmd_create_admin(args):
    """Tạo Super Admin bằng mật khẩu nhập tương tác, không dùng credential mặc định."""
    bootstrap_iam()
    password = _prompt_password()
    with get_iam_db() as db:
        success, err, user = RBACService.create_user(
            db,
            username=args.username,
            email=args.email,
            password=password,
            display_name=args.display_name or args.username,
            role_names=["SUPER_ADMIN"],
            must_change_password=True,
        )
        if success:
            print(f"[+] Đã tạo Super Admin '{user.username}' (ID: {user.id}); yêu cầu đổi mật khẩu lần đầu.")
        else:
            print(f"[-] Lỗi tạo Super Admin: {err}", file=sys.stderr)
            sys.exit(1)


def cmd_list_users(args):
    """Hiển thị danh sách người dùng trong hệ thống."""
    with get_iam_db() as db:
        users = db.query(User).all()
        rows = []
        for u in users:
            roles_str = ", ".join([r.name for r in u.roles])
            rows.append([
                u.id,
                u.username,
                u.email,
                u.display_name,
                u.status,
                roles_str or "(None)",
                u.failed_login_attempts,
                u.last_login_at.strftime("%Y-%m-%d %H:%M") if u.last_login_at else "Never",
            ])
        headers = ["User ID", "Username", "Email", "Display Name", "Status", "Roles", "Failed", "Last Login"]
        print(tabulate(rows, headers=headers, tablefmt="psql"))


def cmd_list_roles(args):
    """Hiển thị danh sách vai trò và số lượng quyền hạn."""
    with get_iam_db() as db:
        roles = db.query(Role).all()
        rows = []
        for r in roles:
            rows.append([
                r.id,
                r.name,
                "YES" if r.is_system else "NO",
                len(r.permissions),
                r.description,
            ])
        headers = ["Role ID", "Name", "System Role", "Perm Count", "Description"]
        print(tabulate(rows, headers=headers, tablefmt="psql"))


def cmd_unlock_user(args):
    """Mở khóa tài khoản."""
    with get_iam_db() as db:
        user = db.query(User).filter(User.username == args.username.strip().lower()).first()
        if not user:
            print(f"[-] Không tìm thấy người dùng '{args.username}'", file=sys.stderr)
            sys.exit(1)
        success, err = RBACService.unlock_user(db, user.id)
        if success:
            print(f"[+] Đã mở khóa thành công cho tài khoản '{user.username}'.")
        else:
            print(f"[-] Lỗi mở khóa: {err}", file=sys.stderr)
            sys.exit(1)


def _user_by_name(db, username):
    user = db.query(User).filter(User.username == username.strip().lower()).first()
    if not user:
        print(f"[-] Không tìm thấy người dùng '{username}'", file=sys.stderr)
        sys.exit(1)
    return user


def cmd_set_status(args, status):
    """A-04: vô hiệu hóa (thu hồi mọi phiên) hoặc kích hoạt lại tài khoản."""
    with get_iam_db() as db:
        user = _user_by_name(db, args.username)
        success, err = RBACService.set_user_status(db, user.id, status)
        if not success:
            print(f"[-] {err}", file=sys.stderr)
            sys.exit(1)
        print(f"[+] '{user.username}' -> {status}" + (" (mọi phiên đã bị thu hồi)" if status == "DISABLED" else ""))


def cmd_reset_password(args):
    """A-04: đặt lại mật khẩu (nhập ẩn), thu hồi mọi phiên, mặc định buộc đổi lần đăng nhập sau."""
    password = _prompt_password()
    with get_iam_db() as db:
        user = _user_by_name(db, args.username)
        success, err = RBACService.admin_reset_password(db, user.id, password,
                                                         must_change_password=not args.no_force_change)
        if not success:
            print(f"[-] {err}", file=sys.stderr)
            sys.exit(1)
        print(f"[+] Đã đặt lại mật khẩu cho '{user.username}' (mọi phiên đã bị thu hồi).")


def cmd_set_roles(args):
    """Thay toàn bộ vai trò của một tài khoản (ví dụ SENIOR_SOC_ANALYST cho người duyệt Four-Eyes)."""
    roles = [r.strip().upper() for r in args.roles.split(",") if r.strip()]
    with get_iam_db() as db:
        user = _user_by_name(db, args.username)
        success, err = RBACService.assign_roles_to_user(db, user.id, roles)
        if not success:
            print(f"[-] {err}", file=sys.stderr)
            sys.exit(1)
        print(f"[+] '{user.username}' roles -> {roles}")


def main():
    parser = argparse.ArgumentParser(description="SOC-AI-SOAR IAM Management CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # init-db
    subparsers.add_parser("init-db", help="Khởi tạo bảng cơ sở dữ liệu IAM")
    subparsers.add_parser("check-db", help="Kiểm tra kết nối CSDL (chỉ đọc)")
    from soar.recommendation.store import DEFAULT_DB_PATH

    import_parser = subparsers.add_parser(
        "import-recommendations",
        help="Nhập recommendation SQLite sang PostgreSQL theo cách idempotent, chỉ đọc nguồn",
    )
    import_parser.add_argument("--source", default=str(DEFAULT_DB_PATH), help="Đường dẫn SQLite nguồn")

    # bootstrap
    subparsers.add_parser("bootstrap", help="Nạp permissions và roles, không tạo tài khoản")

    admin_parser = subparsers.add_parser("create-admin", help="Tạo Super Admin bằng password nhập tương tác")
    admin_parser.add_argument("--username", required=True, help="Tên đăng nhập")
    admin_parser.add_argument("--email", required=True, help="Địa chỉ email")
    admin_parser.add_argument("--display-name", default="", help="Tên hiển thị")

    # create-user
    cu_parser = subparsers.add_parser("create-user", help="Tạo người dùng mới")
    cu_parser.add_argument("--username", required=True, help="Tên đăng nhập")
    cu_parser.add_argument("--email", required=True, help="Địa chỉ email")
    cu_parser.add_argument("--display-name", default="", help="Tên hiển thị")
    cu_parser.add_argument("--roles", default="TIER1_ANALYST", help="Danh sách vai trò (cách nhau dấu phẩy)")
    cu_parser.add_argument("--skip-must-change-pw", action="store_true", help="Không bắt buộc đổi mật khẩu lần đầu")

    for name, help_text in (("disable-user", "Vô hiệu hóa tài khoản và thu hồi mọi phiên (A-04)"),
                            ("enable-user", "Kích hoạt lại tài khoản")):
        sp = subparsers.add_parser(name, help=help_text)
        sp.add_argument("--username", required=True, help="Tên đăng nhập")
    rp = subparsers.add_parser("reset-password", help="Đặt lại mật khẩu (nhập ẩn), thu hồi mọi phiên (A-04)")
    rp.add_argument("--username", required=True, help="Tên đăng nhập")
    rp.add_argument("--no-force-change", action="store_true", help="Không buộc đổi mật khẩu ở lần đăng nhập sau")

    sr = subparsers.add_parser("set-roles", help="Thay vai trò của tài khoản (phân tách dấu phẩy)")
    sr.add_argument("--username", required=True)
    sr.add_argument("--roles", required=True, help="Ví dụ: SENIOR_SOC_ANALYST")

    # list-users
    subparsers.add_parser("list-users", help="Liệt kê danh sách người dùng")

    # list-roles
    subparsers.add_parser("list-roles", help="Liệt kê danh sách vai trò")

    # unlock-user
    unlock_parser = subparsers.add_parser("unlock-user", help="Mở khóa tài khoản")
    unlock_parser.add_argument("--username", required=True, help="Tên đăng nhập cần mở khóa")

    args = parser.parse_args()

    dispatch = {
        "init-db": cmd_init_db,
        "check-db": cmd_check_db,
        "import-recommendations": cmd_import_recommendations,
        "bootstrap": cmd_bootstrap,
        "disable-user": lambda a: cmd_set_status(a, "DISABLED"),
        "enable-user": lambda a: cmd_set_status(a, "ACTIVE"),
        "reset-password": cmd_reset_password,
        "set-roles": cmd_set_roles,
        "create-admin": cmd_create_admin,
        "create-user": cmd_create_user,
        "list-users": cmd_list_users,
        "list-roles": cmd_list_roles,
        "unlock-user": cmd_unlock_user,
    }

    if args.command in dispatch:
        dispatch[args.command](args)


if __name__ == "__main__":
    main()
