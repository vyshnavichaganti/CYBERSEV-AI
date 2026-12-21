import os
import tempfile
import uuid
from typing import Dict, Any, Optional, Tuple
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("CYBERSEV_SKIP_STARTUP_INIT", "1")

from backend.app.main import app
from backend.app.db.session import Base, get_db
from backend.app.db.init_db import init_database


class IsolatedTestDatabase:
    """
    Creates an isolated temporary SQLite database for automated tests so tests
    never mutate the project's real `data/cybersev.db`.
    """

    def __init__(self, seed_demo_data: bool = True):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.engine = create_engine(
            f"sqlite:///{self.db_path}",
            connect_args={"check_same_thread": False},
        )

        @event.listens_for(self.engine, "connect")
        def _pragma(dbapi_conn, _):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

        self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
        Base.metadata.create_all(bind=self.engine)
        init_database(
            session_factory=self.SessionLocal,
            target_engine=self.engine,
            seed_demo_data=seed_demo_data,
        )
        self._prev_override = app.dependency_overrides.get(get_db)

        def _override_get_db():
            session = self.SessionLocal()
            try:
                yield session
            finally:
                session.close()

        app.dependency_overrides[get_db] = _override_get_db

        # Reset process-local sliding-window rate-limit buckets per isolated test suite
        mw = getattr(app, "middleware_stack", None)
        while mw is not None:
            if hasattr(mw, "requests"):
                mw.requests.clear()
            if hasattr(mw, "auth_requests"):
                mw.auth_requests.clear()
            mw = getattr(mw, "app", None)

    def close(self) -> None:
        if self._prev_override is not None:
            app.dependency_overrides[get_db] = self._prev_override
        else:
            app.dependency_overrides.pop(get_db, None)
        self.engine.dispose()
        if os.path.exists(self.db_path):
            os.remove(self.db_path)


def create_authenticated_headers(
    client,
    org_name: str = "Test Security Org",
    email: Optional[str] = None,
    role: str = "ADMIN",
) -> Tuple[Dict[str, str], Dict[str, Any]]:
    """
    Registers an organization + ADMIN user (and optionally creates a lower-privileged
    user inside that org) and returns `(headers, user_info)`.
    """
    uid = uuid.uuid4().hex[:8]
    admin_email = email or f"admin-{uid}@example.com"
    password = "StrongTestPassword!123"
    reg_res = client.post(
        "/api/v1/auth/register",
        json={
            "organization_name": f"{org_name} {uid}",
            "email": admin_email,
            "full_name": "Test Admin",
            "password": password,
        },
    )
    assert reg_res.status_code == 201, reg_res.text
    admin_data = reg_res.json()
    admin_headers = {"Authorization": f"Bearer {admin_data['access_token']}"}

    if role == "ADMIN":
        return admin_headers, admin_data["user"]

    user_email = f"{role.lower()}-{uid}@example.com"
    create_res = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={
            "email": user_email,
            "full_name": f"Test {role}",
            "password": password,
            "role": role,
        },
    )
    assert create_res.status_code == 201, create_res.text
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": user_email, "password": password},
    )
    assert login_res.status_code == 200, login_res.text
    login_data = login_res.json()
    return {"Authorization": f"Bearer {login_data['access_token']}"}, login_data["user"]
