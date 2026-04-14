import re
import html


class SimpleWAF:
    """
    Intentionally bypassable WAF for eWPTX practice.

    Bypass techniques students should discover:
    - Case variation (UnIoN, SeLeCt)
    - Inline comments (UN/**/ION)
    - Double URL encoding
    - Alternative syntax/tags
    - Null bytes
    - Unicode normalization issues
    """

    SQL_BLACKLIST = [
        r'\bunion\b', r'\bselect\b', r'\binsert\b', r'\bupdate\b',
        r'\bdelete\b', r'\bdrop\b', r'\bfrom\b', r'\bwhere\b',
        r'\bor\b', r'\band\b', r'--', r'#', r'/\*',
        r'\bexec\b', r'\bexecute\b', r'\bxp_\w+',
        r'\bwaitfor\b', r'\bdelay\b', r'\bbenchmark\b',
        r'\bsleep\b', r'\bload_file\b', r'\binto\s+outfile\b',
    ]

    XSS_BLACKLIST = [
        r'<script', r'</script', r'javascript:', r'vbscript:',
        r'\bonerror\b', r'\bonload\b', r'\bonclick\b',
        r'\balert\s*\(', r'\bprompt\s*\(', r'\bconfirm\s*\(',
        r'\bdocument\.cookie\b', r'\bdocument\.write\b',
        r'<iframe', r'<object', r'<embed',
    ]

    @staticmethod
    def check_sqli(user_input):
        """
        Checks for SQL injection patterns.
        Vulnerability: Only checks lowercase - case mixing bypasses it.
        Also doesn't handle inline SQL comments or double encoding.
        """
        if not user_input:
            return False, user_input
        lower_input = user_input.lower()
        for pattern in SimpleWAF.SQL_BLACKLIST:
            if re.search(pattern, lower_input):
                return True, None
        return False, user_input

    @staticmethod
    def check_sqli_strict(user_input):
        """
        Stricter SQL check used on certain endpoints.
        Vulnerability: Doesn't handle inline comments like UN/**/ION
        or double URL encoding like %2527 -> %27 -> '
        """
        if not user_input:
            return False, user_input
        normalized = user_input.lower().replace(' ', '')
        for pattern in SimpleWAF.SQL_BLACKLIST:
            clean_pattern = pattern.replace(r'\b', '').replace(' ', '')
            if clean_pattern in normalized:
                return True, None
        single_quote_count = user_input.count("'")
        if single_quote_count > 2:
            return True, None
        return False, user_input

    @staticmethod
    def check_xss(user_input):
        """
        Checks for XSS patterns.
        Vulnerability: Doesn't block all event handlers (ontoggle, onfocus,
        onmouseover, etc.) or SVG/math tags. Also doesn't handle
        case-mixed tags like <ScRiPt> or encoded payloads.
        """
        if not user_input:
            return False, user_input
        lower_input = user_input.lower()
        for pattern in SimpleWAF.XSS_BLACKLIST:
            if re.search(pattern, lower_input):
                return True, None
        return False, user_input

    @staticmethod
    def check_xss_strict(user_input):
        """
        Stricter XSS filter - strips known dangerous tags entirely.
        Vulnerability: Uses regex to strip tags which can be bypassed
        with nested/malformed tags like <scr<script>ipt>
        """
        if not user_input:
            return False, user_input
        blocked, _ = SimpleWAF.check_xss(user_input)
        if blocked:
            cleaned = re.sub(r'<(script|iframe|object|embed)[^>]*>.*?</\1>',
                             '', user_input, flags=re.IGNORECASE | re.DOTALL)
            cleaned = re.sub(r'<(script|iframe|object|embed)[^>]*/?>', '',
                             cleaned, flags=re.IGNORECASE)
            return False, cleaned
        return False, user_input

    @staticmethod
    def sanitize_output(text):
        """HTML entity encoding - used on some outputs but not all."""
        return html.escape(str(text))
