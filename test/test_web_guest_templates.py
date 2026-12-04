"""Guest mode, part three: off by default, and the UX half (a guest is not shown dead buttons).

The server is what enforces the split (test_web_guest_mode.py); these check that the
real templates also leave the controls out, so the page is not full of buttons that 403.
"""
from flask import render_template

from test._api_v3_test_helpers import api_v3_module  # noqa: F401 - fixture
from test._guest_mode_helpers import (  # noqa: F401 - fixtures
    HTML, LAN, admin, build, config_manager, guest_env, visitor)
from web_interface import auth as web_auth


def _render(app, name, client=None, **ctx):
    headers = {}
    if client is not None:   # carry an admin's session cookie into the render
        jar = client._cookies if hasattr(client, '_cookies') else {}
        headers['Cookie'] = '; '.join(f'{c.key}={c.value}' for c in jar.values())
    with app.test_request_context('/', environ_base={'REMOTE_ADDR': LAN}, headers=headers):
        app.preprocess_request()
        return render_template(name, **ctx)


class TestOffByDefault:
    def test_without_guest_mode_nothing_changes(self, monkeypatch, config_manager, api_v3_module):
        for name in ('LEDMATRIX_GUEST_MODE', 'LEDMATRIX_ADMIN_PASSWORD_HASH', 'LEDMATRIX_GUEST_INSTALLS'):
            monkeypatch.delenv(name, raising=False)
        c = visitor(build(config_manager, api_v3_module))
        assert web_auth.guest_mode() is False
        assert c.get('/partials/general').status_code == 200
        assert c.get('/api/v3/auth/status').status_code == 200
        assert c.get('/login').status_code == 302   # login is off: straight back

    def test_guest_mode_without_a_password_serves_guests_and_blocks_admin(self, monkeypatch, config_manager,
                                                                           api_v3_module):
        monkeypatch.setenv('LEDMATRIX_GUEST_MODE', '1')
        monkeypatch.delenv('LEDMATRIX_ADMIN_PASSWORD_HASH', raising=False)
        c = visitor(build(config_manager, api_v3_module))
        assert c.get('/partials/plugins').status_code == 200
        assert c.get('/partials/general').status_code == 403
        r = c.get('/login', headers=HTML)
        assert r.status_code == 503 and b'No admin password' in r.data   # explains itself, no redirect loop

    def test_templates_render_everything_without_the_guest_context(self, monkeypatch, config_manager, api_v3_module):
        """A template rendered outside the real app (no context processor) must show everything."""
        for name in ('LEDMATRIX_GUEST_MODE', 'LEDMATRIX_ADMIN_PASSWORD_HASH'):
            monkeypatch.delenv(name, raising=False)
        app = build(config_manager, api_v3_module)
        html = _render(app, 'v3/base.html')
        assert "activeTab = 'general'" in html and 'Admin login' not in html
        assert 'window.LEDMATRIX_GUEST_VIEW = false' in html


class TestGuestTemplates:
    def test_base_hides_settings_tabs_and_shows_the_admin_login_link(self, guest_env, config_manager, api_v3_module):
        html = _render(build(config_manager, api_v3_module), 'v3/base.html')
        assert "activeTab = 'general'" not in html and "activeTab = 'logs'" not in html
        assert "activeTab = 'tools'" not in html and "activeTab = 'config-editor'" not in html
        assert "activeTab = 'overview'" in html and "activeTab = 'plugins'" in html
        assert 'Admin login' in html and 'window.LEDMATRIX_GUEST_VIEW = true' in html
        # the buttons themselves (the page script keeps an 'Update Now' string for applyUpdate)
        assert 'id="settings-search"' not in html
        assert 'onclick="applyUpdate()"' not in html and 'onclick="window.restartPendingNow()"' not in html

    def test_base_for_an_admin_is_the_full_interface(self, guest_env, config_manager, api_v3_module):
        app = build(config_manager, api_v3_module)
        html = _render(app, 'v3/base.html', client=admin(app))
        assert "activeTab = 'general'" in html and "activeTab = 'logs'" in html
        assert 'Admin login' not in html and 'window.LEDMATRIX_GUEST_VIEW = false' in html

    def test_overview_hides_system_actions_for_a_guest(self, guest_env, config_manager, api_v3_module):
        html = _render(build(config_manager, api_v3_module), 'v3/partials/overview.html',
                       main_config={}, is_windows=True)
        # Markers of the controls themselves (the page's script still mentions some of these words).
        for text in ('hx-post="/api/v3/system/action"', 'onclick="checkForUpdates', 'id="getting-started-card"',
                     'Reboot System', 'Restart Web Service', 'Stop Display'):
            assert text not in html, text
        assert 'Live Display Preview' in html and 'ledmatrix-version' in html

    def test_overview_for_an_admin_has_the_quick_actions(self, guest_env, config_manager, api_v3_module):
        app = build(config_manager, api_v3_module)
        html = _render(app, 'v3/partials/overview.html', client=admin(app), main_config={}, is_windows=True)
        for text in ('hx-post="/api/v3/system/action"', 'onclick="checkForUpdates', 'id="getting-started-card"',
                     'Restart Web Service', 'Stop Display'):
            assert text in html, text

    def test_plugin_page_hides_plugin_changes_when_installs_are_off(self, guest_env, config_manager, api_v3_module):
        guest_env.setenv('LEDMATRIX_GUEST_INSTALLS', 'none')
        html = _render(build(config_manager, api_v3_module), 'v3/partials/plugins.html')
        for text in ('update-all-plugins-btn', 'restart-display-btn', 'github-token-input',
                     'Install from GitHub', 'starlark-upload-btn'):
            assert text not in html, text
        assert 'Plugin Store' in html and 'plugin-store-grid' in html
        assert 'window.LEDMATRIX_GUEST_CANNOT_INSTALL = true' in _render(
            build(config_manager, api_v3_module), 'v3/base.html')

    def test_plugin_page_keeps_install_controls_when_all(self, guest_env, config_manager, api_v3_module):
        html = _render(build(config_manager, api_v3_module), 'v3/partials/plugins.html')
        assert 'update-all-plugins-btn' in html and 'Install from GitHub' in html
        assert 'restart-display-btn' not in html and 'github-token-input' not in html   # always admin
