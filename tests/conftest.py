import os

# Должно выполняться до импорта app: движок создаётся при импорте app.database
os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.database import Base, get_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def client():
    """Клиент с чистой SQLite in-memory базой на каждый тест (изоляция)."""
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(bind=engine)
    testing_session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override_get_db():
        db = testing_session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def metric_value(text: str, name: str, labels: dict | None = None) -> float:
    """Достаёт значение метрики из текста /metrics (0.0, если серии ещё нет)."""
    wanted = {f'{k}="{v}"' for k, v in (labels or {}).items()}
    for line in text.splitlines():
        if line.startswith("#") or not line.startswith(name):
            continue
        head, _, value = line.rpartition(" ")
        series, _, label_part = head.partition("{")
        if series != name:
            continue
        have = set(label_part.rstrip("}").split(",")) if label_part else set()
        if wanted <= have:
            return float(value)
    return 0.0
