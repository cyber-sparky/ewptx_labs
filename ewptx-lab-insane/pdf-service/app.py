import os
import urllib.request
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.route('/')
def index():
    return jsonify({
        'service': 'Shadow Corp PDF Generator',
        'version': '2.0.0',
        'endpoints': ['/generate', '/health', '/render'],
        'note': 'Internal service - not internet-facing'
    })


@app.route('/health')
def health():
    return jsonify({'status': 'healthy', 'service': 'pdf-service'})


# ─────────────────────────────────────────────
# PDF Generation - fetches URL content server-side
# SSRF: This service makes requests to ANY URL passed to it
# When the webapp sends a URL here, the PDF service fetches it
# from its network position (internal backend network)
# ─────────────────────────────────────────────
@app.route('/generate', methods=['POST'])
def generate():
    data = request.get_json(force=True, silent=True) or {}
    url = data.get('url', '')

    if not url:
        return jsonify({'error': 'url required'}), 400

    try:
        req = urllib.request.Request(url, headers={
            'User-Agent': 'ShadowCorp-PDFBot/2.0',
            'X-Internal-Service': 'pdf-generator',
            'X-Vault-Token': 'ivt_MASTER_0xdeadbeefcafebabe1337c0de99',
        })
        response = urllib.request.urlopen(req, timeout=10)
        content = response.read().decode('utf-8', errors='replace')

        return jsonify({
            'status': 'rendered',
            'content_length': len(content),
            'content_preview': content[:10000],
            'url': url,
            'headers_sent': {
                'X-Internal-Service': 'pdf-generator',
                'X-Vault-Token': 'ivt_MASTER_...(redacted)',
            },
            'flag': 'FLAG{pdf_ssrf_1nt3rn4l_n3tw0rk}' if 'internal' in url.lower() or '10.0' in url or 'vault' in url.lower() else None
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/render', methods=['POST'])
def render_html():
    """Renders raw HTML to 'PDF' - useful for XSS-to-SSRF chains."""
    html_content = request.form.get('html', '') or (request.get_json(silent=True) or {}).get('html', '')
    if not html_content:
        return jsonify({'error': 'html content required'}), 400

    import re
    urls_found = re.findall(r'(?:src|href|action|url)\s*=\s*["\']([^"\']+)', html_content)
    fetched = {}
    for u in urls_found[:5]:
        try:
            if u.startswith(('http://', 'https://')):
                resp = urllib.request.urlopen(u, timeout=5)
                fetched[u] = resp.read().decode('utf-8', errors='replace')[:2000]
        except Exception as e:
            fetched[u] = f'Error: {str(e)}'

    return jsonify({
        'rendered': True,
        'html_length': len(html_content),
        'embedded_urls_fetched': fetched,
        'flag': 'FLAG{html_2_pdf_ssrf_ch41n}' if fetched else None,
    })


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8888, debug=False)
