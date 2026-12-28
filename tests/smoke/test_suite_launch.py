from __future__ import annotations

import os
import shutil
import urllib.request

import pytest


@pytest.mark.smoke
def test_suite_launches_and_serves_all_health_endpoints(suite):
    assert suite.get_json(f'{suite.tessera_url}/health').status == 200
    assert suite.get_json(f'{suite.vestigia_url}/health').status == 200
    assert suite.get_json(f'{suite.verityflux_url}/health').status == 200


@pytest.mark.smoke
def test_suite_dashboards_are_served(suite):
    assert suite.streamlit_health(8501) == 'ok'
    assert suite.streamlit_health(8502) == 'ok'
    assert suite.streamlit_health(8503) == 'ok'
    assert '<!DOCTYPE html>' in suite.streamlit_html(8502)


@pytest.mark.smoke
@pytest.mark.skipif(shutil.which('node') is None or os.getenv('SUITE_CONSOLE', 'true') != 'true', reason='the console needs Node')
def test_suite_console_is_served_and_reaches_the_apis(suite):
    base = 'http://127.0.0.1:' + suite.env.get('CONSOLE_PORT', '5173')
    with urllib.request.urlopen(base + '/', timeout=30) as page:
        assert b'<div id="root">' in page.read()
    for tool in ('tessera', 'vestigia', 'verityflux'):
        assert suite.get_json(f'{base}/api/{tool}/health').status == 200
    # The console adds credentials, so a request from another website is refused.
    assert suite.get_json(f'{base}/api/vestigia/events', headers={'Sec-Fetch-Site': 'cross-site'}).status == 404
