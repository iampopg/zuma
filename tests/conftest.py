import os
import sys
import pytest

# Ensure zuma-dashboard is on path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Force SQLite in-memory for tests
os.environ["ZUMA_DATABASE_URL"] = "sqlite://"


@pytest.fixture(autouse=True)
def fresh_db():
    """Create fresh tables for every test."""
    from db import Base, engine, Session
    Base.metadata.create_all(engine)
    yield
    Session.remove()
    Base.metadata.drop_all(engine)


@pytest.fixture
def app():
    from zuma import app as flask_app
    flask_app.config["TESTING"] = True
    flask_app.config["SECRET_KEY"] = "test"
    return flask_app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def authed_client(app, client):
    """Client with an authenticated admin session."""
    import bcrypt
    from db import Session, User
    db = Session()
    db.add(User(
        id="test-uid",
        email="test@zuma.gov.ng",
        password_hash=bcrypt.hashpw("test123".encode(), bcrypt.gensalt()).decode(),
        name="Test Admin",
        role="admin",
    ))
    db.commit()
    db.close()

    with client.session_transaction() as sess:
        sess["user_id"] = "test-uid"
        sess["user_email"] = "test@zuma.gov.ng"
        sess["user_name"] = "Test Admin"
        sess["user_role"] = "admin"
    return client
