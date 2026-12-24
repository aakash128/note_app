"""Mask cookies, tokens and keys before a report leaves your machine.

This is pattern matching, so it only catches common shapes. Read every exported
report before you send it.
"""

import re

MASK = "[REDACTED]"

# Request headers whose whole value is a credential.
_HEADERS = (
    r"(?:proxy-)?authorization|cookie|x-api-key|api-key|x-auth-token|"
    r"x-access-token|x-csrf-?token|x-xsrf-token|x-amz-security-token"
)
# Leaves documentation placeholders such as "Bearer <token>" readable.
_NOT_PLACEHOLDER = r"(?![ \t]*(?:[A-Za-z]+ )?[<{])"
# Parameter, variable and JSON key names that hold secrets.
_NAMES = (
    r"(?:[\w-]*(?:token|secret|password|passwd|pwd|signature|api[_-]?key|secret[_-]?key|"
    r"access[_-]?key(?:[_-]?id)?|private[_-]?key|sess(?:ion)?(?:[_-]?id)?)|pass)"
)

# The (?<!...) checks stop a long run of characters from being rescanned at every
# position, which would freeze the export on a large pasted response.
RULES = [
    (re.compile(pattern, flags), replacement)
    for pattern, replacement, flags in [
        # Private key blocks
        (r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", MASK, re.S),
        # Set-Cookie: keep the name and flags, since findings are often about them
        (r"""(set-cookie[ \t]*:[ \t]*[^=;\s"']+=)(?:"[^"\r\n]*"|[^;\r\n"'`]+)""", rf"\1{MASK}", re.I),
        # Quoted header: curl -H 'Cookie: a=b' or `Cookie: a=b`
        (
            rf"""(["'`])((?:{_HEADERS})[ \t]*:[ \t]*){_NOT_PLACEHOLDER}(?:(?!\1)[^\r\n])+""",
            rf"\1\2{MASK}",
            re.I,
        ),
        # Header on its own line, including curl -v output
        (
            rf"^([ \t]*(?:[<>][ \t]+)?(?:{_HEADERS})[ \t]*:[ \t]*){_NOT_PLACEHOLDER}\S.*$",
            rf"\1{MASK}",
            re.I | re.M,
        ),
        # curl -b and --cookie
        (
            r"""((?<!\S)(?:-b|--cookie)(?:[ \t]+|=))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"']+=[^\s"']*)""",
            rf"\1{MASK}",
            0,
        ),
        # curl -u user:password (leaves sqlmap -u http://... alone)
        (
            r"""((?<!\S)(?:-u|--user)(?:[ \t]+|=)["']?(?![A-Za-z]+://)[^\s:"'/]+:)[^\s"']+""",
            rf"\1{MASK}",
            0,
        ),
        # https://user:password@host
        (r"""((?<![\w+.-])[a-z][a-z0-9+.-]*://[^/\s:@"']+:)[^/\s@"']+(?=@)""", rf"\1{MASK}", re.I),
        # Bearer tokens. A digit is required, so "Bearer authentication" survives.
        (r"(\bbearer[ \t]+)(?=[\w.~+/=-]*\d)[\w.~+/=-]{8,}", rf"\1{MASK}", re.I),
        # JSON Web Tokens
        (r"(?<![\w-])eyJ[\w-]{4,}\.[\w-]{4,}\.[\w-]*", "[REDACTED JWT]", 0),
        # AWS, GitHub, Google, Slack and Stripe keys
        (
            r"(?<![\w-])(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{22,}"
            r"|AIza[\w-]{35}|xox[abprs]-[\w-]{10,}|[sr]k_live_[A-Za-z0-9]{10,})",
            MASK,
            0,
        ),
        # Quoted key and value: {"password": "..."} or {'session': '...'}
        (
            rf"""((["'])(?:{_NAMES}|authorization|(?:set-)?cookie)\2[ \t]*:[ \t]*(["']))"""
            r"""(?:\\.|(?!\3)[^\\\r\n])+(?=\3)""",
            rf"\1{MASK}",
            re.I,
        ),
        # Assignment with a quoted value: SECRET_KEY = '...' or apiKey: "..."
        # The ? and & exclusion keeps XSS payloads in query strings readable.
        (rf"""((?<![\w?&-]){_NAMES}[ \t]*[:=][ \t]*(["']))[^"'\s<>]{{4,}}(?=\2)""", rf"\1{MASK}", re.I),
        # Query string, form body or .env line: access_token=...
        (rf"""((?<![\w-]){_NAMES}=)[^\s&"'`;<>\[\]]+""", rf"\1{MASK}", re.I),
    ]
]


def redact(text):
    text = text.replace("\r\n", "\n")
    for pattern, replacement in RULES:
        text = pattern.sub(replacement, text)
    return text
