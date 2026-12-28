import pytest, os

os.environ.update(
    DATABASE_URL="sqlite://",
    ADMIN_KEY="admin-test",
    VIEW_KEY="view-test",
    ANALYST_KEY="analyst-test",
    MODEL_PROVIDER="offline",
)
os.environ.pop("REDIS_URL", None)
from db import *


@pytest.fixture
def s():
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    Base.metadata.drop_all(engine)
