"""
Script khởi tạo / reset tài khoản Admin cho DATN Security Platform.

Cách chạy (BẮT BUỘC activate venv và chạy từ E:\\DATN\\server):
    cd E:\\DATN\\server
    .venv\\Scripts\\activate
    python create_admin.py

Tuỳ chỉnh thông tin:
    python create_admin.py --username admin --password 123456
"""
import argparse
import asyncio
import sys
from pathlib import Path

# Đảm bảo package 'app' luôn tìm được dù script được gọi từ thư mục nào.
# Path(__file__).parent = thư mục chứa script này = E:\\DATN\\server
_SERVER_DIR = str(Path(__file__).parent.resolve())
if _SERVER_DIR not in sys.path:
    sys.path.insert(0, _SERVER_DIR)


async def create_or_reset_admin(username: str, password: str, email: str) -> None:
    from sqlalchemy import select

    from app.core.database import AsyncSessionLocal
    from app.core.security import hash_password
    from app.models.admin_user import AdminUser

    print(f"\n[DATN] Kết nối database và xử lý tài khoản '{username}'...")

    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(AdminUser).where(AdminUser.username == username)
        )
        existing: AdminUser | None = result.scalar_one_or_none()

        if existing:
            # Reset thay vì tạo mới — tránh UniqueViolation
            existing.hashed_password = hash_password(password)
            existing.email = email
            existing.is_active = True
            await db.commit()
            print(f"[✓] Admin '{username}' đã tồn tại → mật khẩu đã được RESET.")
        else:
            admin = AdminUser(
                username=username,
                email=email,
                hashed_password=hash_password(password),
                is_active=True,
            )
            db.add(admin)
            await db.commit()
            print(f"[✓] Admin '{username}' đã được TẠO MỚI.")

    print(f"    Username : {username}")
    print(f"    Password : {password}")
    print(f"    Email    : {email}")
    print(f"\n    → Đăng nhập tại: http://localhost:3000/login\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Tạo / reset tài khoản admin DATN")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--password", default="123456")
    parser.add_argument("--email",    default="admin@datn.local")
    args = parser.parse_args()
    asyncio.run(create_or_reset_admin(args.username, args.password, args.email))


if __name__ == "__main__":
    main()

