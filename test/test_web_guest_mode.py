"""Guest mode: the admin/customer split on an instance's web UI (web_interface/auth.py).

With LEDMATRIX_GUEST_MODE set, a visitor with no admin credentials may use only an
allowlist of pages and API routes (the Plugin Store, an installed plugin's own config).
Everything else -- Settings tabs, logs, system actions, backup/restore -- needs the admin
password. These drive the REAL api_v3 routes, so a route added later without a decision
is caught as "reachable by a guest but not on the allowlist".
"""
import pytest
from werkzeug.security import generate_password_hash

from test._api_v3_test_helpers import api_v3_module  # noqa: F401 - fixture
from test._guest_mode_helpers import (  # noqa: F401 - fixtures
    HTML, PASSWORD, admin, build, config_manager, guest_env, visitor)
from web_interface import auth as web_auth


class TestGuestMayUse:
    def test_the_interface_and_the_two_customer_tabs(self, guest_env, config_manager, api_v3_module):
        c = visitor(build(config_manager, api_v3_module))
        assert c.get('/', headers=HTML).status_code == 200
        assert c.get('/v3/', headers=HTML).status_code == 200
        for path in ('/partials/overview', '/partials/plugins', '/v3/partials/plugins',
                     '/partials/plugin-config/clock'):
            assert c.get(path).status_code == 200, path

    def test_an_installed_plugins_own_config_api(self, guest_env, config_manager, api_v3_module):
        c = visitor(build(config_manager, api_v3_module))
        for path in ('/api/v3/plugins/installed', '/api/v3/plugins/config?plugin_id=clock',
                     '/api/v3/plugins/schema?plugin_id=clock', '/api/v3/plugins/store/list',
                     '/api/v3/display/on-demand/status', '/api/v3/health'):
            assert c.get(path).status_code not in (401, 403), path
        assert c.post('/api/v3/plugins/toggle', json={}).status_code not in (401, 403)
        assert c.post('/api/v3/plugins/config', json={}).status_code not in (401, 403)


class TestGuestMayNot:
    ADMIN_ONLY_GET = ['/partials/general', '/partials/display', '/partials/logs', '/partials/tools',
                      '/partials/raw-json', '/partials/backup-restore', '/partials/wifi',
                      '/partials/fonts', '/partials/cache', '/partials/durations', '/partials/schedule',
                      '/partials/operation-history', '/v3/partials/general',
                      '/api/v3/logs', '/api/v3/config/main', '/api/v3/config/secrets',
                      '/api/v3/system/status', '/api/v3/wifi/status', '/api/v3/wifi/scan',
                      '/api/v3/backup/list', '/api/v3/cache/list', '/api/v3/auth/status',
                      '/api/v3/hardware/status', '/api/v3/system/git-info', '/api/v3/stream/logs']
    ADMIN_ONLY_POST = ['/api/v3/system/action', '/api/v3/config/main', '/api/v3/config/raw/main',
                       '/api/v3/config/raw/secrets', '/api/v3/config/schedule',
                       '/api/v3/backup/restore', '/api/v3/backup/export', '/api/v3/wifi/connect',
                       '/api/v3/cache/delete', '/api/v3/fonts/upload', '/api/v3/auth/password',
                       '/api/v3/auth/tokens', '/api/v3/auth/disable', '/api/v3/system/update-channel']

    @pytest.mark.parametrize('path', ADMIN_ONLY_GET)
    def test_admin_only_reads_are_refused(self, guest_env, config_manager, api_v3_module, path):
        r = visitor(build(config_manager, api_v3_module)).get(path)
        assert r.status_code == 403, (path, r.status_code)

    @pytest.mark.parametrize('path', ADMIN_ONLY_POST)
    def test_admin_only_writes_are_refused(self, guest_env, config_manager, api_v3_module, path):
        r = visitor(build(config_manager, api_v3_module)).post(path, json={'action': 'reboot_system'})
        assert r.status_code == 403, (path, r.status_code)
        assert r.get_json()['error_code'] == 'ADMIN_REQUIRED'

    def test_system_actions_never_run(self, guest_env, config_manager, api_v3_module):
        c = visitor(build(config_manager, api_v3_module))
        for action in ('reboot_system', 'shutdown_system', 'restart_display_service',
                       'restart_web_service', 'git_pull', 'start_display', 'stop_display'):
            assert c.post('/api/v3/system/action', json={'action': action}).status_code == 403, action

    def test_an_admin_page_sends_a_browser_to_the_login_form(self, guest_env, config_manager, api_v3_module):
        r = visitor(build(config_manager, api_v3_module)).get('/partials/general', headers=HTML)
        assert r.status_code == 302 and r.headers['Location'].startswith('/login')

    def test_a_background_call_is_a_403_not_a_page_redirect(self, guest_env, config_manager, api_v3_module):
        """The page's fetch wrapper turns 401 + X-LEDMatrix-Login into a full-page redirect; a guest's page
        must never be yanked to a login form because one background request was admin-only."""
        r = visitor(build(config_manager, api_v3_module)).get('/api/v3/logs')
        assert r.status_code == 403 and 'X-LEDMatrix-Login' not in r.headers

    def test_a_wrong_token_is_not_a_way_in(self, guest_env, config_manager, api_v3_module):
        c = visitor(build(config_manager, api_v3_module), headers={'Authorization': 'Bearer lmx_nope'})
        assert c.get('/api/v3/logs').status_code == 401


class TestTunnel:
    """cloudflared on the same machine connects from 127.0.0.1: that must not read as 'the machine itself'."""

    @pytest.mark.parametrize('header', ['CF-Connecting-IP', 'CF-Ray', 'X-Forwarded-For', 'True-Client-IP'])
    def test_a_tunnelled_request_is_a_guest(self, guest_env, config_manager, api_v3_module, header):
        c = visitor(build(config_manager, api_v3_module), address='127.0.0.1', headers={header: '203.0.113.9'})
        assert c.get('/partials/general').status_code == 403
        assert c.post('/api/v3/system/action', json={'action': 'reboot_system'}).status_code == 403
        assert c.get('/partials/plugins').status_code == 200

    def test_the_machine_itself_is_admin(self, guest_env, config_manager, api_v3_module):
        c = visitor(build(config_manager, api_v3_module), address='127.0.0.1')
        assert c.get('/partials/general').status_code == 200


class TestAdminLogin:
    def test_login_unlocks_what_a_guest_cannot_reach(self, guest_env, config_manager, api_v3_module):
        c = admin(build(config_manager, api_v3_module))
        assert c.get('/partials/general').status_code == 200
        assert c.get('/api/v3/auth/status').status_code == 200
        assert c.get('/api/v3/logs').status_code != 403

    def test_a_wrong_password_is_refused(self, guest_env, config_manager, api_v3_module):
        c = visitor(build(config_manager, api_v3_module))
        assert c.post('/login', data={'password': 'wrong'}).status_code == 401
        assert c.get('/partials/general').status_code == 403

    def test_login_returns_to_the_page_asked_for(self, guest_env, config_manager, api_v3_module):
        c = visitor(build(config_manager, api_v3_module))
        login_url = c.get('/partials/general', headers=HTML).headers['Location']
        r = c.post(login_url, data={'password': PASSWORD})
        assert r.status_code == 302 and r.headers['Location'] == '/partials/general'

    def test_login_does_not_redirect_off_site(self, guest_env, config_manager, api_v3_module):
        c = visitor(build(config_manager, api_v3_module))
        for target in ('//evil.example', 'https://evil.example', '/\\evil.example', '/%2f%2fevil.example'):
            r = c.post('/login', data={'password': PASSWORD, 'next': target})
            assert r.headers['Location'] == '/', target

    def test_the_login_form_is_shown_to_a_guest(self, guest_env, config_manager, api_v3_module):
        r = visitor(build(config_manager, api_v3_module)).get('/login', headers=HTML)
        assert r.status_code == 200 and b'name="password"' in r.data

    def test_logout_returns_to_the_guest_pages(self, guest_env, config_manager, api_v3_module):
        c = admin(build(config_manager, api_v3_module))
        assert c.post('/logout').headers['Location'] == '/'
        assert c.get('/partials/general').status_code == 403

    def test_a_cookie_signed_under_another_password_is_not_admin(self, guest_env, config_manager, api_v3_module):
        c = admin(build(config_manager, api_v3_module))
        guest_env.setenv('LEDMATRIX_ADMIN_PASSWORD_HASH', generate_password_hash('a different password'))
        assert c.get('/partials/general').status_code == 403

    def test_the_cookie_is_lax_and_httponly_and_host_only_by_default(self, guest_env, config_manager, api_v3_module):
        cookie = visitor(build(config_manager, api_v3_module)).post(
            '/login', data={'password': PASSWORD}).headers['Set-Cookie']
        assert 'SameSite=Lax' in cookie and 'HttpOnly' in cookie
        assert 'Domain=' not in cookie and 'Secure' not in cookie

    def test_cookie_domain_and_secure_are_opt_in(self, guest_env, config_manager, api_v3_module):
        guest_env.setenv('LEDMATRIX_COOKIE_DOMAIN', '.example.com')
        guest_env.setenv('LEDMATRIX_COOKIE_SECURE', '1')
        cookie = visitor(build(config_manager, api_v3_module)).post(
            '/login', data={'password': PASSWORD}).headers['Set-Cookie']
        assert 'Domain=example.com' in cookie and 'Secure' in cookie and 'SameSite=Lax' in cookie

    def test_one_session_key_makes_a_login_work_on_every_instance(self, guest_env, config_manager, api_v3_module):
        guest_env.setenv('LEDMATRIX_SESSION_SECRET', 'shared-by-all-instances')
        cookie = visitor(build(config_manager, api_v3_module)).post(
            '/login', data={'password': PASSWORD}).headers['Set-Cookie'].split(';')[0]
        other = visitor(build(config_manager, api_v3_module))
        name, value = cookie.split('=', 1)
        other.set_cookie(name, value, domain='localhost')
        assert other.get('/partials/general').status_code == 200
