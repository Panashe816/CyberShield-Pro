import os

from app.database.connection import get_db
from app.models.entities import User


def main():
    password_hash = os.getenv("CYBERSHIELD_ADMIN_PASSWORD_HASH")
    if not password_hash:
        print("Administrator bootstrap not requested")
        return

    username = os.environ["CYBERSHIELD_ADMIN_USERNAME"]
    email = os.environ["CYBERSHIELD_ADMIN_EMAIL"].lower()

    g = get_db()
    db = next(g)

    try:
        if db.query(User).filter(User.role == "admin").first():
            print("Administrator already exists")
            return

        existing = db.query(User).filter(
            (User.username == username) |
            (User.email == email)
        ).first()

        if existing:
            raise RuntimeError("Administrator identity already in use")

        admin = User(
            username=username,
            email=email,
            hashed_password=password_hash,
            role="admin",
            is_active=True
        )

        db.add(admin)
        db.commit()
        print("Cloud administrator created successfully")

    finally:
        g.close()


if __name__ == "__main__":
    main()
