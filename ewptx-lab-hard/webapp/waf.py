import re
import html
import urllib.parse


class AdvancedWAF:
    """
    Harder WAF for advanced eWPTX practice.

    This WAF is significantly harder to bypass than the basic lab.
    Bypass techniques students must discover:
    - Inline comments within keywords (UN/**/ION) with nested comments
    - Double URL encoding (%2527 -> %27 -> ')
    - Unicode normalization (\u0027 for quotes)
    - HTTP Parameter Pollution
    - Chunked transfer encoding abuse
    - Overlong UTF-8 encoding
    - Using LIKE instead of = with wildcards
    - Scientific notation in numeric contexts (1e0)
    - Hex encoding of strings (0x61646D696E = 'admin')
    """

    SQL_PATTERNS = [
        r'(?i)\bunion\b', r'(?i)\bselect\b', r'(?i)\binsert\b',
        r'(?i)\bupdate\b', r'(?i)\bdelete\b', r'(?i)\bdrop\b',
        r'(?i)\bfrom\b', r'(?i)\bwhere\b', r'(?i)\bhaving\b',
        r'(?i)\border\s+by\b', r'(?i)\bgroup\s+by\b',
        r'(?i)\bor\b', r'(?i)\band\b',
        r'--', r'#', r'/\*',
        r'(?i)\bexec\b', r'(?i)\bwaitfor\b', r'(?i)\bbenchmark\b',
        r'(?i)\bsleep\b', r'(?i)\bload_file\b',
        r'(?i)\binto\s+(out|dump)file\b',
        r'(?i)\bconcat\b', r'(?i)\bgroup_concat\b',
        r'(?i)\binformation_schema\b',
        r'(?i)\bsubstring\b', r'(?i)\bascii\b', r'(?i)\bord\b',
        r'(?i)\bchar\b', r'(?i)\bcast\b', r'(?i)\bconvert\b',
    ]

    XSS_PATTERNS = [
        r'(?i)<\s*script', r'(?i)</\s*script',
        r'(?i)javascript\s*:', r'(?i)vbscript\s*:',
        r'(?i)\bon\w+\s*=',  # catches ALL event handlers
        r'(?i)\balert\s*\(', r'(?i)\bprompt\s*\(',
        r'(?i)\bconfirm\s*\(', r'(?i)\beval\s*\(',
        r'(?i)document\s*\.', r'(?i)window\s*\.',
        r'(?i)<\s*iframe', r'(?i)<\s*object', r'(?i)<\s*embed',
        r'(?i)<\s*svg', r'(?i)<\s*math',
        r'(?i)<\s*details', r'(?i)<\s*marquee',
        r'(?i)\bfetch\s*\(', r'(?i)\bXMLHttpRequest\b',
        r'(?i)import\s*\(', r'(?i)\brequire\s*\(',
    ]

    TRAVERSAL_PATTERNS = [
        r'\.\./', r'\.\.\\', r'%2e%2e', r'%252e',
        r'%c0%ae', r'%c1%1c',  # overlong UTF-8
        r'\.\.%2f', r'%2e%2e%2f', r'%2e%2e/',
        r'\.\.%5c', r'%2e\./', r'\.%2e/',
        r'\\.\.\\'
    ]

    @staticmethod
    def _normalize_input(user_input):
        """Decode one layer of URL encoding before checking."""
        try:
            decoded = urllib.parse.unquote(user_input)
            return decoded
        except Exception:
            return user_input

    @staticmethod
    def check_sqli(user_input, strict=True):
        """
        Advanced SQL injection detection.

        Vulnerability: Only decodes ONE layer of URL encoding.
        Double-encoding (%2527) survives as %27 after first decode.
        Also doesn't handle inline comments splitting keywords:
           S/**/E/**/L/**/E/**/C/**/T  (but basic UN/**/ION IS caught now)
        Hex-encoded strings bypass string matching.
        """
        if not user_input:
            return False, user_input

        normalized = AdvancedWAF._normalize_input(user_input)
        without_comments = re.sub(r'/\*.*?\*/', '', normalized)

        for pattern in AdvancedWAF.SQL_PATTERNS:
            if re.search(pattern, normalized):
                return True, None
            if re.search(pattern, without_comments):
                return True, None

        dangerous_chars = ["'", '"', ';', '`']
        char_count = sum(normalized.count(c) for c in dangerous_chars)
        if strict and char_count > 3:
            return True, None

        return False, user_input

    @staticmethod
    def check_sqli_light(user_input):
        """
        Lighter check for endpoints where false positives are costly.
        Vulnerability: Doesn't strip comments before checking,
        and only looks at raw input (no URL decoding).
        """
        if not user_input:
            return False, user_input

        critical_patterns = [
            r'(?i)\bunion\s+select\b',
            r'(?i)\bor\s+1\s*=\s*1',
            r"(?i)'\s*(or|and)\s+",
            r'(?i)\bdrop\s+table\b',
            r'(?i)\binto\s+outfile\b',
        ]
        for pattern in critical_patterns:
            if re.search(pattern, user_input):
                return True, None
        return False, user_input

    @staticmethod
    def check_xss(user_input, level='strict'):
        """
        Advanced XSS detection.

        Vulnerability at level='moderate':
        - Catches on* event handlers via regex but doesn't handle
          unusual whitespace (tab, newline between 'on' and handler name)
        - Doesn't detect data: URI scheme
        - Doesn't detect <base> tag injection
        - Doesn't handle HTML entities like &#x6F;&#x6E;error

        Vulnerability at level='strict':
        - Catches most vectors but misses <base href=> and
          CSS-based vectors like expression() or url()
        - Doesn't handle mutation XSS (mXSS) payloads
        """
        if not user_input:
            return False, user_input

        normalized = AdvancedWAF._normalize_input(user_input)

        if level == 'strict':
            patterns = AdvancedWAF.XSS_PATTERNS
        else:
            patterns = AdvancedWAF.XSS_PATTERNS[:8]

        for pattern in patterns:
            if re.search(pattern, normalized):
                return True, None
        return False, user_input

    @staticmethod
    def check_traversal(user_input):
        """
        Path traversal detection.

        Vulnerability: Doesn't handle:
        - Symlink following
        - Double URL encoding (%252e%252e%252f)
        - Null byte injection (%00)
        - URL-encoded backslash on certain parsers
        - /proc/self/cwd/../../../etc/passwd style paths
        """
        if not user_input:
            return False, user_input
        normalized = AdvancedWAF._normalize_input(user_input).lower()
        for pattern in AdvancedWAF.TRAVERSAL_PATTERNS:
            if re.search(pattern, normalized):
                return True, None
        return False, user_input

    @staticmethod
    def check_ssrf(url):
        """
        SSRF detection - much harder to bypass than basic lab.

        Vulnerability:
        - Doesn't handle DNS rebinding attacks
        - Doesn't resolve hostname before checking (redirect bypass)
        - Doesn't block IPv6 (http://[::1]/)
        - Doesn't block decimal IP (http://2130706433/)
        - Doesn't block octal IP (http://0177.0.0.1/)
        - Doesn't handle URL with credentials (http://a@internal-api:5000/)
        """
        if not url:
            return False, url

        blocked_hosts = [
            'localhost', '127.0.0.1', '0.0.0.0',
            'internal', 'metadata', '169.254.169.254',
            '10.0.0', '172.16.', '172.17.', '192.168.',
            'internal-api', 'gateway', 'mongo', 'redis',
        ]
        lower_url = url.lower()
        for host in blocked_hosts:
            if host in lower_url:
                return True, None

        return False, url

    @staticmethod
    def sanitize_html(text):
        return html.escape(str(text), quote=True)
