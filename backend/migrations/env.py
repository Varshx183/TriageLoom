import os
from alembic import context
from sqlalchemy import create_engine
from db import url, Base

with create_engine(os.getenv("OWNER_URL", url)).connect() as conn:
    context.configure(connection=conn, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()
