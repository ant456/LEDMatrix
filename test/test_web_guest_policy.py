"""Guest mode, part two: the plugin-install policy and the fail-closed allowlist.

See test_web_guest_mode.py for the basics. LEDMATRIX_GUEST_INSTALLS picks what a recipient
may do about installing plugins: 'all' (the default), 'store' (curated Plugin Store only)
or 'none' (admin only).
"""
from test._api_v3_test_helpers import api_v3_module  # noqa: F401 - fixture
from test._guest_mode_helpers import (  # noqa: F401 - fixtures
    admin, build, config_manager, guest_env, visitor)
from web_interface import auth as web_auth

INSTALL = ['/api/v3/plugins/install', '/api/v3/plugins/install-from-url', '/api/v3/plugins/uninstall',
           '/api/v3/plugins/update', '/api/v3/plugins/saved-repositories', '/api/v3/plugins/registry-from-url',
           '/api/v3/starlark/upload', '/api/v3/starlark/install-pixlet']


def _post(client, path):
    return client.post(path, json={}).status_code


class TestInstallPolicy:
    def test_all_is_the_default_and_lets_a_guest_install_and_uninstall(self, guest_env, config_manager, api_v3_module):
        c = visitor(build(config_manager, api_v3_module))
        for path in INSTALL:
            assert _post(c, path) not in (401, 403), path

    def test_store_allows_only_curated_installs(self, guest_env, config_manager, api_v3_module):
        guest_env.setenv('LEDMATRIX_GUEST_INSTALLS', 'store')
        c = visitor(build(config_manager, api_v3_module))
        assert _post(c, '/api/v3/plugins/install') not in (401, 403)
        for path in ('/api/v3/plugins/install-from-url', '/api/v3/plugins/uninstall', '/api/v3/plugins/update',
                     '/api/v3/plugins/saved-repositories', '/api/v3/plugins/registry-from-url',
                     '/api/v3/starlark/upload', '/api/v3/starlark/install-pixlet'):
            assert _post(c, path) == 403, path

    def test_none_makes_every_plugin_change_admin_only(self, guest_env, config_manager, api_v3_module):
        guest_env.setenv('LEDMATRIX_GUEST_INSTALLS', 'none')
        c = visitor(build(config_manager, api_v3_module))
        for path in INSTALL:
            assert _post(c, path) == 403, path
        assert c.get('/api/v3/plugins/store/list').status_code not in (401, 403)   # browsing stays open



class TestAllowlistIsComplete:
    """Fail closed: a route nobody decided about must be admin-only, and the lists must name real routes."""

    @staticmethod
    def _api_endpoints(app):
        return {r.endpoint for r in app.url_map.iter_rules() if r.endpoint.startswith('api_v3.')}

    def test_allowlists_name_only_routes_that_exist(self, guest_env, config_manager, api_v3_module):
        app = build(config_manager, api_v3_module)
        named = {e for e in (web_auth.GUEST_ENDPOINTS | web_auth.GUEST_INSTALL_ENDPOINTS_ALL
                             | web_auth.GUEST_INSTALL_ENDPOINTS_STORE) if e.startswith('api_v3.')}
        missing = named - self._api_endpoints(app)
        assert not missing, f'allowlisted routes that do not exist (renamed?): {sorted(missing)}'
        assert web_auth.GUEST_INSTALL_ENDPOINTS_STORE <= web_auth.GUEST_INSTALL_ENDPOINTS_ALL

    def test_every_route_a_guest_can_reach_is_on_the_allowlist(self, guest_env, config_manager, api_v3_module):
        app = build(config_manager, api_v3_module)
        allowed = web_auth.GUEST_ENDPOINTS | web_auth.GUEST_INSTALL_ENDPOINTS_ALL
        c = visitor(app)
        reachable = set()
        for rule in app.url_map.iter_rules():
            if not rule.endpoint.startswith('api_v3.'):
                continue
            path = rule.rule
            for arg in rule.arguments:
                path = path.replace('<path:%s>' % arg, 'x').replace('<%s>' % arg, 'x')
            for method in sorted(rule.methods - {'HEAD', 'OPTIONS'}):
                r = c.open(path, method=method, json={} if method != 'GET' else None)
                body = r.get_json(silent=True) or {}
                if not (r.status_code == 403 and body.get('error_code') == 'ADMIN_REQUIRED'):
                    reachable.add(rule.endpoint)
        assert reachable <= allowed, f'reachable by a guest but not allowlisted: {sorted(reachable - allowed)}'

    def test_the_most_dangerous_routes_are_never_allowlisted(self):
        every_list = (web_auth.GUEST_ENDPOINTS | web_auth.GUEST_INSTALL_ENDPOINTS_ALL
                      | web_auth.GUEST_INSTALL_ENDPOINTS_STORE)
        for endpoint in ('api_v3.execute_system_action', 'api_v3.get_logs', 'api_v3.save_main_config',
                         'api_v3.save_raw_main_config', 'api_v3.save_raw_secrets_config',
                         'api_v3.get_secrets_config', 'api_v3.backup_restore', 'api_v3.connect_wifi',
                         'api_v3.set_web_password', 'api_v3.create_api_token', 'api_v3.disable_web_login'):
            assert endpoint not in every_list, endpoint

    def test_the_explicit_decorator_is_on_the_highest_risk_routes(self, guest_env, config_manager, api_v3_module):
        """require_admin is the second lock: it refuses a guest on its own, whatever the allowlist says."""
        app = build(config_manager, api_v3_module)
        for endpoint in ('api_v3.execute_system_action', 'api_v3.get_logs', 'api_v3.save_main_config',
                         'api_v3.backup_restore', 'api_v3.connect_wifi', 'api_v3.save_raw_secrets_config',
                         'api_v3.save_raw_main_config', 'api_v3.get_secrets_config'):
            assert getattr(app.view_functions[endpoint], '__wrapped__', None) is not None, endpoint

    def test_require_admin_refuses_a_guest_even_if_the_allowlist_let_it_in(self, guest_env, config_manager,
                                                                           api_v3_module, monkeypatch):
        app = build(config_manager, api_v3_module)
        monkeypatch.setattr(web_auth, 'GUEST_ENDPOINTS',
                            web_auth.GUEST_ENDPOINTS | {'api_v3.execute_system_action', 'api_v3.get_logs'})
        c = visitor(app)
        assert c.post('/api/v3/system/action', json={'action': 'reboot_system'}).status_code == 403
        assert c.get('/api/v3/logs').status_code == 403

    def test_a_typo_narrows_rather_than_widens(self, guest_env, config_manager, api_v3_module):
        guest_env.setenv('LEDMATRIX_GUEST_INSTALLS', 'al')
        assert web_auth.guest_install_policy() == 'none'
        assert _post(visitor(build(config_manager, api_v3_module)), '/api/v3/plugins/install') == 403

    def test_the_admin_can_always_install(self, guest_env, config_manager, api_v3_module):
        guest_env.setenv('LEDMATRIX_GUEST_INSTALLS', 'none')
        c = admin(build(config_manager, api_v3_module))
        for path in INSTALL:
            assert _post(c, path) not in (401, 403), path
