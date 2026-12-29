import io
import os
import sys

import pytest
from config import TestConfig

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture()
def app(tmp_path):
    from smg import create_app, db
    cfg = type('Cfg', (TestConfig,), {})()
    cfg.SQLALCHEMY_DATABASE_URI = f'sqlite:///{tmp_path / "t.db"}'
    cfg.VAULT_DIR = tmp_path / 'vault'
    cfg.VAULT_DIR.mkdir(exist_ok=True)
    a = create_app(cfg)
    with a.app_context():
        db.create_all()
        from smg.seed import init_and_seed
        init_and_seed()
    yield a


from smg import socketio
from smg.rate_limit import _ATTEMPTS, is_blocked, record_failure, reset, THRESHOLD


def test_socketio_unauthenticated_cannot_connect(app):
    client = app.test_client()
    sio = socketio.test_client(app, flask_test_client=client)
    assert not sio.is_connected()


def test_socketio_authenticated_officer_connects(app):
    client = app.test_client()
    client.post('/login', data={'email': 'officer1@smgpolice.demo', 'password': 'Demo@1234'})
    sio = socketio.test_client(app, flask_test_client=client)
    assert sio.is_connected()
    sio.disconnect()


def test_socketio_supervisor_connects(app):
    client = app.test_client()
    client.post('/login', data={'email': 'supervisor@smgpolice.demo', 'password': 'Demo@1234'})
    sio = socketio.test_client(app, flask_test_client=client)
    assert sio.is_connected()
    sio.disconnect()


def _login_fail(client, email, password='wrong'):
    return client.post('/login', data={'email': email, 'password': password}, follow_redirects=False)


def test_login_rate_limit_integration(app):
    _ATTEMPTS.clear()
    client = app.test_client()
    email = 'officer1@smgpolice.demo'
    for _ in range(5):
        r = _login_fail(client, email)
        assert r.status_code in (401, 302, 200)
    r = _login_fail(client, email)
    assert r.status_code == 429


def test_login_success_resets_counter(app):
    _ATTEMPTS.clear()
    client = app.test_client()
    email = 'officer2@smgpolice.demo'
    for _ in range(3):
        _login_fail(client, email)
    r = client.post('/login', data={'email': email, 'password': 'Demo@1234'}, follow_redirects=False)
    assert r.status_code in (302, 200)
    from smg.rate_limit import is_blocked
    assert is_blocked(f'127.0.0.1:{email}') is False


def test_rate_limit_blocks_after_threshold(app):
    key = '1.1.1.1:a@b.com'
    _ATTEMPTS.clear()
    for _ in range(THRESHOLD):
        record_failure(key)
    assert is_blocked(key) is True


def test_rate_limit_reset_clears(app):
    key = '2.2.2.2:c@d.com'
    _ATTEMPTS.clear()
    for _ in range(THRESHOLD):
        record_failure(key)
    reset(key)
    assert is_blocked(key) is False


def test_rate_limit_isolation(app):
    _ATTEMPTS.clear()
    for _ in range(THRESHOLD):
        record_failure('ip1:x@y.com')
    assert is_blocked('ip2:x@y.com') is False


def test_upload_rejects_bad_magic(app):
    from smg.helpers import validate_upload
    from werkzeug.datastructures import FileStorage
    with app.app_context():
        data = b'GIF89a' + b'\x00' * 10
        fs = FileStorage(stream=io.BytesIO(data), filename='x.jpg', content_type='image/jpeg')
        try:
            validate_upload(fs)
            assert False, 'should raise'
        except ValueError:
            pass


def test_gps_source_default_unknown(app):
    with app.app_context():
        from smg.models import Inspection
        insp = Inspection.query.first()
        if insp is not None:
            assert insp.location_source is not None
