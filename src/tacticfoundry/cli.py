"""TacticFoundry command-line interface."""

from __future__ import annotations

import argparse
import getpass
import sys

from tacticfoundry import __version__


def _bootstrap_admin() -> int:
    """Interactively create the first administrator user.

    No default password is ever hardcoded. The operator is prompted for
    email, username, and password at runtime.
    """
    from tacticfoundry.auth.service import hash_password
    from tacticfoundry.core.config import settings
    from tacticfoundry.db.base import Base, SessionLocal, engine
    from tacticfoundry.db.models import Organization, Role, User, UserRole
    from tacticfoundry.core.permissions import ROLE_PERMISSIONS, ROLES

    # Ensure tables exist
    Base.metadata.create_all(bind=engine)

    db = SessionLocal()
    try:
        # Create default organization if none exists
        org = db.query(Organization).first()
        if not org:
            org = Organization(
                name="default",
                display_name="Default Organization",
            )
            db.add(org)
            db.commit()
            db.refresh(org)

        # Seed roles and permissions idempotently
        for role_name, (description, is_system) in ROLES.items():
            role = db.query(Role).filter(Role.name == role_name).first()
            if not role:
                role = Role(
                    name=role_name,
                    description=description,
                    is_system=is_system,
                )
                db.add(role)
                db.commit()
                db.refresh(role)

            # Seed permissions
            from tacticfoundry.db.models import Permission

            for perm_name, perm_desc in __import__(
                "tacticfoundry.core.permissions", fromlist=["PERMISSIONS"]
            ).PERMISSIONS.items():
                perm = (
                    db.query(Permission)
                    .filter(Permission.name == perm_name)
                    .first()
                )
                if not perm:
                    resource, action = perm_name.split(":", 1)
                    perm = Permission(
                        name=perm_name,
                        resource=resource,
                        action=action,
                        description=perm_desc,
                    )
                    db.add(perm)
                    db.commit()
                    db.refresh(perm)

                # Grant permission to role if not already
                from tacticfoundry.db.models import RolePermission

                existing = (
                    db.query(RolePermission)
                    .filter(
                        RolePermission.role_id == role.id,
                        RolePermission.permission_id == perm.id,
                    )
                    .first()
                )
                if not existing:
                    db.add(RolePermission(role_id=role.id, permission_id=perm.id))
            db.commit()

        # Prompt for admin credentials (no hardcoded default)
        email = input("Admin email [admin@tacticfoundry.local]: ").strip() or settings.bootstrap_admin_email
        username = input("Admin username [admin]: ").strip() or settings.bootstrap_admin_username
        password = getpass.getpass("Admin password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Passwords do not match.", file=sys.stderr)
            return 1
        if len(password) < 8:
            print("Password must be at least 8 characters.", file=sys.stderr)
            return 1

        # Check if admin already exists
        if db.query(User).filter(User.username == username).first():
            print(f"User {username} already exists.", file=sys.stderr)
            return 1
        if db.query(User).filter(User.email == email).first():
            print(f"Email {email} already exists.", file=sys.stderr)
            return 1

        admin_user = User(
            username=username,
            email=email,
            password_hash=hash_password(password),
            full_name="Platform Administrator",
            is_active=True,
            is_superuser=True,
        )
        db.add(admin_user)
        db.commit()
        db.refresh(admin_user)

        # Assign platform_admin role
        admin_role = db.query(Role).filter(Role.name == "platform_admin").first()
        if admin_role:
            db.add(UserRole(user_id=admin_user.id, role_id=admin_role.id, organization_id=org.id))
            db.commit()

        # Audit
        from tacticfoundry.db.models import AuditEvent
        from tacticfoundry.db.models.base import utc_now

        db.add(
            AuditEvent(
                actor_id=None,
                action="bootstrap.admin_create",
                target=str(admin_user.id),
                outcome="success",
                created_at=utc_now(),
            )
        )
        db.commit()

        print(f"Administrator created: {username} ({email})")
        print("Store the password securely — it cannot be recovered.")
        return 0
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    """Entry point for the `tacticfoundry` console script."""
    parser = argparse.ArgumentParser(
        prog="tacticfoundry",
        description="TacticFoundry Detection Engineering Platform",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"tacticfoundry {__import__('tacticfoundry').__version__}",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("bootstrap-admin", help="Create the first administrator interactively")

    args = parser.parse_args(argv)

    if args.command == "bootstrap-admin":
        return _bootstrap_admin()

    print("TacticFoundry platform ready. Use 'tacticfoundry bootstrap-admin' to create the first admin.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
