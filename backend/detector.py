"""
SHIELD — Rule-Based Detection Engine
Detects: SQLi, XSS, Path Traversal, Command Injection, CSRF, SSRF,
         Log4Shell, JWT Tampering, Sensitive File Access, XXE,
         Open Redirect, NoSQL Injection
"""

import re

RULES = {
    "sqli": {
        "patterns": [
            r"(?i)(\bselect\b.+\bfrom\b)",
            r"(?i)(\bunion\b.+\bselect\b)",
            r"(?i)(or\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?)",
            r"(?i)('\s+or\s+')",
            r"(?i)(sleep\s*\(|benchmark\s*\()",
            r"(?i)(drop\s+table|truncate\s+table)",
            r"'[\s]*--",
            r"(?i)(xp_cmdshell|exec\s*\()",
            r"(?i)(information_schema|pg_tables|sysobjects)",
            r"(?i)(insert\s+into|update\s+\w+\s+set|delete\s+from)",
        ],
        "severity": "HIGH",
        "description": "SQL Injection attempt — malicious SQL syntax found in request.",
        "recommendation": "Use parameterized queries or ORM. Never concatenate user input into SQL.",
    },
    "xss": {
        "patterns": [
            r"(?i)<script[\s>]",
            r"(?i)javascript\s*:",
            r"(?i)on(error|load|click|mouseover|focus|blur)\s*=",
            r"(?i)<(img|svg|iframe|object|embed)[^>]+src\s*=",
            r"(?i)document\.(cookie|location|write)",
            r"(?i)eval\s*\(",
            r"(?i)alert\s*\(",
        ],
        "severity": "HIGH",
        "description": "Cross-Site Scripting (XSS) — script injection payload detected.",
        "recommendation": "Encode all output. Implement Content-Security-Policy headers.",
    },
    "path_traversal": {
        "patterns": [
            r"\.\./",
            r"\.\.\\",
            r"(?i)(%2e%2e|%252e%252e)",
            r"(?i)(etc/passwd|etc/shadow|boot\.ini|win\.ini)",
            r"(?i)/proc/self/",
            r"(?i)(\.\.%2f|%2e%2e%2f)",
        ],
        "severity": "HIGH",
        "description": "Path Traversal — directory escape sequence detected.",
        "recommendation": "Validate and sanitize file paths. Use allowlist for accessible directories.",
    },
    "cmd_injection": {
        "patterns": [
            r"(?i)(;|\||&&|\|\|)\s*(ls|cat|id|whoami|ping|wget|curl|bash|sh|nc|ncat)",
            r"(?i)/bin/(bash|sh|dash|zsh)",
            r"(?i)(system\(|exec\(|popen\(|shell_exec\(|passthru\()",
            r"`[^`]+`",
            r"\$\([^)]+\)",
        ],
        "severity": "CRITICAL",
        "description": "Command Injection — shell command execution payload detected.",
        "recommendation": "Never pass user input to shell functions. Use subprocess with argument lists.",
    },
    "ssrf": {
        "patterns": [
            r"(?i)(http|https|ftp)://(localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)",
            r"(?i)(file://|gopher://|dict://)",
            r"169\.254\.169\.254",
            r"(?i)metadata\.google\.internal",
        ],
        "severity": "CRITICAL",
        "description": "SSRF — internal resource or cloud metadata access attempt detected.",
        "recommendation": "Validate and allowlist all server-side URLs. Block internal IP ranges.",
    },
    "log4shell": {
        "patterns": [
            r"(?i)\$\{jndi\s*:",
            r"(?i)\$\{jndi:(ldap|rmi|dns|iiop|corba|nds|http)s?://",
            r"(?i)\$\{(lower|upper)",
            r"(?i)\$\{env:",
            r"(?i)\$\{sys:",
        ],
        "severity": "CRITICAL",
        "description": "Log4Shell (CVE-2021-44228) — JNDI injection payload detected. Critical RCE vulnerability.",
        "recommendation": "Update Log4j to 2.17.1+. Block JNDI lookups at WAF level immediately.",
    },
    "jwt_tampering": {
        "patterns": [
            r"(?i)\"alg\"\s*:\s*\"none\"",
            r"(?i)alg=none",
            r"eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.",
        ],
        "severity": "HIGH",
        "description": "JWT Tampering — algorithm confusion or 'none' algorithm attack detected.",
        "recommendation": "Reject JWTs with alg:none. Use asymmetric signing. Validate all JWT claims.",
    },
    "sensitive_files": {
        "patterns": [
            r"(?i)/\.(env|git|svn|htpasswd|htaccess|DS_Store)",
            r"(?i)(wp-config\.php|config\.php|database\.yml|settings\.py)",
            r"(?i)(phpinfo\.php|info\.php|test\.php|debug\.php)",
            r"(?i)/\.(git|svn|hg|bzr)/",
            r"(?i)(backup|dump|db)\.(sql|zip|tar|gz|bak)",
            r"(?i)/admin(/|$)|/phpmyadmin|/adminer",
            r"(?i)\.(pem|key|p12|pfx|crt|csr)($|\?)",
            r"\.env($|\?|/)",
        ],
        "severity": "HIGH",
        "description": "Sensitive File Access — attempt to access config, credentials, or admin files.",
        "recommendation": "Block access to sensitive paths. Remove debug files from production. Use allowlists.",
    },
    "xxe": {
        "patterns": [
            r"(?i)<!ENTITY\s+\w+\s+SYSTEM",
            r"(?i)<!DOCTYPE[^>]+\[",
            r"(?i)SYSTEM\s+['\"]file://",
            r"(?i)<!ENTITY\s+%\s+\w+",
        ],
        "severity": "HIGH",
        "description": "XXE Injection — XML External Entity payload detected. May allow file read or SSRF.",
        "recommendation": "Disable external entity processing in XML parsers. Use JSON where possible.",
    },
    "open_redirect": {
        "patterns": [
            r"(?i)(redirect|return|next|url|goto|dest|target)\s*=\s*https?://(?!localhost|127)",
            r"(?i)(redirect|return|next|url|goto)\s*=\s*//[a-z]",
            r"(?i)(redirect_uri|callback)\s*=\s*https?://(?!(localhost|127))",
        ],
        "severity": "MEDIUM",
        "description": "Open Redirect — request attempts to redirect users to an external untrusted domain.",
        "recommendation": "Validate redirect URLs against an allowlist. Never redirect to user-supplied URLs.",
    },
    "nosql_injection": {
        "patterns": [
            r"(?i)\$where\s*:",
            r"\[\$ne\]|\[\$gt\]|\[\$or\]|\[\$regex\]",
            r"\{\s*\"\$(gt|ne|or|regex|where)\"\s*:",
            r"(?i)\$where\s*=",
        ],
        "severity": "HIGH",
        "description": "NoSQL Injection — MongoDB/NoSQL operator injection payload detected.",
        "recommendation": "Sanitize inputs. Use schema validation. Avoid evaluating user input as queries.",
    },
    "csrf": {
        "patterns": [
            r"(?i)(csrf|xsrf)",
            r"(?i)forged.{0,20}request",
        ],
        "severity": "MEDIUM",
        "description": "Potential CSRF pattern detected in request.",
        "recommendation": "Implement CSRF tokens. Validate Origin and Referer headers.",
    },
}


def run_rules(method: str, url: str, body: str, headers: str) -> dict | None:
    target = f"{url} {body} {headers}"
    for attack_type, rule in RULES.items():
        for pattern in rule["patterns"]:
            if re.search(pattern, target):
                return {
                    "attack_type":      attack_type,
                    "severity":         rule["severity"],
                    "description":      rule["description"],
                    "recommendation":   rule["recommendation"],
                    "matched_pattern":  pattern,
                    "detection_method": "rule",
                }
    return None


def get_all_rule_names() -> list:
    return list(RULES.keys())
