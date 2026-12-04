"""Scaffolding for the guest-mode tests (web_interface/auth.py, LEDMATRIX_GUEST_MODE).

Not a test module (the leading underscore keeps pytest from collecting it).

The app built here carries the REAL api_v3 blueprint, so the routes under test are the
routes that ship. Flask's test client reports REMOTE_ADDR 127.0.0.1, which counts as the
machine itself (always admin), so every visitor sets a LAN address explicitly.
"""
import json
from pathlib import Path

import pytest
from flask import Blueprint, Flask
from werkzeug.security import generate_password_hash

from src.config_manager import ConfigManager
from web_interface import auth as web_auth
from web_interface import origin_guard

REPO = Path(__file__).resolve().parent.parent
LAN = '192.168.1.50'
PASSWORD = 'correct horse battery'
HTML = {'Accept': 'text/html', 'Sec-Fetch-Mode': 'navigate'}

_GUEST_ENV = ('LEDMATRIX_GUEST_MODE', 'LEDMATRIX_ADMIN_PASSWORD_HASH', 'LEDMATRIX_GUEST_INSTALLS',
              'LEDMATRIX_SESSION_SECRET', 'LEDMATRIX_COOKIE_DOMAIN', 'LEDMATRIX_COOKIE_SECURE')


@pytest.fixture
def guest_env(monkeypatch):
    """Guest mode on, with an admin password, and no other guest setting."""
    for name in _GUEST_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('LEDMATRIX_GUEST_MODE', '1')
    monkeypatch.setenv('LEDMATRIX_ADMIN_PASSWORD_HASH', generate_password_hash(PASSWORD))
    return monkeypatch


@pytest.fixture
def config_manager(tmp_path):
    (tmp_path / 'config.json').write_text(json.dumps({'display': {'hardware': {'brightness': 50}}}))
    (tmp_path / 'secrets.json').write_text(json.dumps({}))
    return ConfigManager(config_path=str(tmp_path / 'config.json'),
                         secrets_path=str(tmp_path / 'secrets.json'))


def build(config_manager, api_v3_module):
    app = Flask(__name__,
                template_folder=str(REPO / 'web_interface' / 'templates'),
                static_folder=str(REPO / 'web_interface' / 'static'))
    app.config['TESTING'] = True
    app.secret_key = 'per-process-random-in-the-real-app'
    api_v3_module.api_v3.config_manager = config_manager
    app.register_blueprint(api_v3_module.api_v3, url_prefix='/api/v3')

    pages = Blueprint('pages_v3', __name__)

    @pages.route('/')
    def index():
        return 'the interface'

    @pages.route('/partials/<partial_name>')
    def load_partial(partial_name):
        return 'partial ' + partial_name

    @pages.route('/partials/plugin-config/<plugin_id>')
    def load_plugin_config_partial(plugin_id):
        return 'config ' + plugin_id

    app.register_blueprint(pages)
    app.register_blueprint(pages, url_prefix='/v3', name='pages_v3_legacy')
    # The real pages blueprint supplies this to every template (pages_v3.py).
    app.jinja_env.globals['widgets_bundle_url'] = lambda: '/assets/widgets.js'
    origin_guard.init_app(app)
    web_auth.init_app(app, config_manager, limiter=None)
    return app


def visitor(app, address=LAN, headers=None):
    client = app.test_client()
    client.environ_base['REMOTE_ADDR'] = address
    for key, value in (headers or {}).items():
        client.environ_base['HTTP_' + key.upper().replace('-', '_')] = value
    return client


def admin(app):
    """A client that has logged in through the real /login form."""
    client = visitor(app)
    response = client.post('/login', data={'password': PASSWORD, 'next': '/'})
    assert response.status_code == 302, response.get_data(as_text=True)
    return client
