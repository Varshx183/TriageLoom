import os, datetime as dt
from sqlalchemy import create_engine, JSON, String, Float, select, func
from sqlalchemy.orm import DeclarativeBase, mapped_column, Session
from pgvector.sqlalchemy import Vector


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


url = os.getenv("DATABASE_URL", "sqlite:///lab.db")
engine = create_engine(url, pool_pre_ping=True)


class Base(DeclarativeBase):
    pass


class Item(Base):
    __tablename__ = "items"
    id = mapped_column(String, primary_key=True)
    kind = mapped_column(String, index=True, nullable=False)
    title = mapped_column(String, nullable=False)
    data = mapped_column(JSON, nullable=False)
    at = mapped_column(String, index=True, nullable=False)
    vector = mapped_column(Vector(256).with_variant(JSON, "sqlite"))

    def public(self):
        return dict(
            id=self.id, kind=self.kind, title=self.title, at=self.at, **self.data
        )


def rows(s, kind):
    return s.scalars(
        select(Item).filter_by(kind=kind).order_by(Item.at.desc(), Item.id)
    ).all()


def scope_default():
    return "live" if os.getenv("WAZUH_LIVE") == "1" else "all"


def scoped(stmt, scope=None):
    scope = scope or scope_default()
    if scope == "all":
        return stmt
    return stmt.where(Item.data["origin"].as_string() == scope)


def operational(s, kind, scope=None):
    return s.scalars(
        scoped(select(Item).filter_by(kind=kind), scope).order_by(
            Item.at.desc(), Item.id
        )
    ).all()


def put(s, kind, key, title, at=None, **data):
    item = s.get(Item, key)
    if item and item.kind != kind:
        raise ValueError("key conflict")
    if item and item.title == title and data == item.data:
        return item
    if not item:
        item = Item(id=key, kind=kind)
        s.add(item)
    item.title, item.data, item.at = title, data, at or now()
    if kind in ("intel", "cve", "asset", "case", "event", "phish", "task"):
        from sklearn.feature_extraction.text import HashingVectorizer

        item.vector = (
            HashingVectorizer(n_features=256, alternate_sign=False)
            .transform([key + " " + title + " " + str(data)])
            .toarray()[0]
            .tolist()
        )
    return item
