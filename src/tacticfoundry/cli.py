"""TacticFoundry command-line interface."""

from __future__ import annotations

import argparse
import getpass
import sys

from tacticfoundry import __version__


def _check_migrations_applied() -> bool:
    """Verify Alembic migrations are up to date before bootstrapping.

    Fails safely if migrations are missing or pending.
    """
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from alembic.runtime.migration import MigrationContext
    from sqlalchemy import create_engine

    from tacticfoundry.core.config import settings

    engine = create_engine(settings.database_url)
    with engine.connect() as connection:
        context = MigrationContext.configure(connection)
        current_rev = context.get_current_revision()

    script_dir = ScriptDirectory.from_config(Config("alembic.ini"))
    head_rev = script_dir.get_current_head()

    if current_rev != head_rev:
        print(
            f"Migrations not applied: current={current_rev}, head={head_rev}. "
            "Run 'alembic upgrade head' before bootstrap.",
            file=sys.stderr,
        )
        return False
    return True


def _bootstrap_admin() -> int:
    """Interactively create the first administrator user.

    No default password is ever hardcoded. The operator is prompted for
    email, username, and password at runtime.

    Bootstrap process:
    1. Verify Alembic migrations are applied
    2. Create default organization
    3. Seed roles and permissions idempotently (using ROLE_PERMISSIONS[role_name])
    4. Create admin user with organization membership
    5. Assign platform_admin role
    6. Audit bootstrap operation
    """
    from tacticfoundry.auth.service import hash_password
    from tacticfoundry.core.config import settings
    from tacticfoundry.core.permissions import (
        ROLES,
        get_seed_permissions_for_role,
    )
    from tacticfoundry.db.base import SessionLocal, engine
    from tacticfoundry.db.models import (
        AuditEvent,
        Organization,
        Permission,
        Role,
        RolePermission,
        User,
        UserOrganization,
        UserRole,
    )
    from tacticfoundry.db.models.base import utc_now

    # Step 1: Verify migrations are applied
    if not _check_migrations_applied():
        return 1

    db = SessionLocal()
    try:
        # Step 2: Create default organization if none exists
        org = db.query(Organization).first()
        if not org:
            org = Organization(
                name="default",
                display_name="Default Organization",
            )
            db.add(org)
            db.commit()
            db.refresh(org)

        # Step 3: Seed roles and permissions idempotently
        # Use ROLE_PERMISSIONS[role_name] to assign ONLY the intended
        # permissions for each role (not all permissions for all roles).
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

            # Seed permissions (only those not already present)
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

            # Grant ONLY this role's intended permissions (not all perms)
            role_perm_names = get_seed_permissions_for_role(role_name)
            for perm_name in role_perm_names:
                perm = (
                    db.query(Permission)
                    .filter(Permission.name == perm_name)
                    .first()
                )
                if perm is None:
                    continue  # should not happen; permissions seeded above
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

        # Step 4: Prompt for admin credentials (no hardcoded default)
        email = (
            input("Admin email [admin@tacticfoundry.local]: ").strip()
            or settings.bootstrap_admin_email
        )
        username = (
            input("Admin username [admin]: ").strip()
            or settings.bootstrap_admin_username
        )
        password = getpass.getpass("Admin password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Passwords do not match.", file=sys.stderr)
            return 1
        if len(password) < 8:
            print("Password must be at least 8 characters.", file=sys.stderr)
            return 1

        # Step 5: Check if admin already exists
        if db.query(User).filter(User.username == username).first():
            print(f"User {username} already exists.", file=sys.stderr)
            return 1
        if db.query(User).filter(User.email == email).first():
            print(f"Email {email} already exists.", file=sys.stderr)
            return 1

        # Create admin user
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

        # Step 6: Create organization membership for admin
        membership = UserOrganization(
            user_id=admin_user.id,
            organization_id=org.id,
        )
        db.add(membership)

        # Assign platform_admin role (scoped to organization)
        admin_role = db.query(Role).filter(Role.name == "platform_admin").first()
        if admin_role:
            user_role = UserRole(
                user_id=admin_user.id,
                role_id=admin_role.id,
                organization_id=org.id,
            )
            db.add(user_role)

        # Step 7: Audit bootstrap operation
        db.add(
            AuditEvent(
                actor_id=None,
                action="bootstrap.admin_create",
                target=str(admin_user.id),
                outcome="success",
                details="Initial administrator bootstrapped",
                created_at=utc_now(),
            )
        )
        db.commit()

        print(f"Administrator created: {username} ({email})")
        print(f"Organization: {org.name} ({org.display_name})")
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
