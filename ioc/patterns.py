IPV4_PATTERN = (
    r"\b(?:"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\."
    r"){3}"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

URL_PATTERN = r"https?://[^\s'\"<>]+"

DOMAIN_PATTERN = (
    r"\b"
    r"(?![A-Za-z0-9_-]+\.(?:exe|dll|ps1|bat|cmd|js|vbs|zip|rar|txt|doc|docx|xls|xlsx|pdf)\b)"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}"
    r"\b"
)

FILENAME_PATTERN = (
    r"\b[a-zA-Z0-9_-]+\."
    r"(?:exe|dll|ps1|bat|cmd|js|vbs|zip|rar|txt|doc|docx|xls|xlsx|pdf)\b"
)