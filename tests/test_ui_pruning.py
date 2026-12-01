import urllib.request
import urllib.error

BASE = 'http://127.0.0.1:8000'

def test_favicon_accessible():
    print('--- 1. FAVICON ACCESSIBILITY ---')
    with urllib.request.urlopen(f'{BASE}/static/img/logo.png') as resp:
        print('Favicon HTTP Status:', resp.status)
        print('Content-Type:', resp.headers.get('Content-Type'))
        assert resp.status == 200
        data = resp.read()
        assert len(data) > 1000
    print('Favicon is accessible: PASSED')

def test_html_pruned():
    print('\n--- 2. UI PURGING & INTEGRITY ---')
    with urllib.request.urlopen(f'{BASE}/') as resp:
        html = resp.read().decode('utf-8')

    assert '<link rel="icon" type="image/png" href="/static/img/logo.png" />' in html, 'Favicon tag missing!'
    print('Favicon tag in <head>: PASSED')

    forbidden = [
        'tab-btn-history', 'tab-btn-benchmark', 'tab-btn-resilience',
        'tab-history', 'tab-benchmark', 'tab-resilience',
        'cve-requests-proxy-leak', 'auth-modal', 'repo-menu-btn',
        'Lines Scanned', 'System Uptime', 'Exploit 1:', 'Paste Your Own Code'
    ]
    for item in forbidden:
        assert item not in html, f'Forbidden element found: {item}'
    print('All fake tabs, dummy counters, and boilerplate pruned: PASSED')

    required = [
        'auth-repo-container', 'auth-btn', 'repo-menu-dropdown',
        'github-pr-url-input', 'run-review-btn', 'review-results-container',
        'health-score-value', 'findings-list', 'Shuddhay Shirish Salunkhe'
    ]
    for item in required:
        assert item in html, f'Required element missing: {item}'
    print('All core allowed elements and author footer present: PASSED')

if __name__ == '__main__':
    test_favicon_accessible()
    test_html_pruned()
    print('\n>>> ALL UI PRUNING VERIFICATIONS PASSED! <<<')
