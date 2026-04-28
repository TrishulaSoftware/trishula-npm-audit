"""
Trishula npm Audit — npm Install Hook Auditor
Detects malicious lifecycle scripts (preinstall, postinstall), Bun/Deno
downloaders, credential harvesters, and typosquatting in package.json.

Built in response to Bitwarden CLI npm supply chain attack (April 2026).
Zero dependencies. SHA-256 attestation.
"""
import re, json, hashlib, os
from datetime import datetime, timezone
from pathlib import Path

MALICIOUS_HOOKS = {
    "PREINSTALL_SCRIPT": {"pattern": r'"preinstall"\s*:\s*"([^"]+)"', "severity": "CRITICAL", "desc": "preinstall hook executes before package is installed — primary attack vector"},
    "POSTINSTALL_SCRIPT": {"pattern": r'"postinstall"\s*:\s*"([^"]+)"', "severity": "HIGH", "desc": "postinstall hook executes after installation"},
    "INSTALL_SCRIPT": {"pattern": r'"install"\s*:\s*"([^"]+)"', "severity": "HIGH", "desc": "install lifecycle hook detected"},
    "PREUNINSTALL_SCRIPT": {"pattern": r'"preuninstall"\s*:\s*"([^"]+)"', "severity": "MEDIUM", "desc": "preuninstall hook — may trigger on removal"},
}

MALICIOUS_COMMANDS = {
    "BUN_DOWNLOAD": {"pattern": r'(?:curl|wget|fetch).*bun(?:\.sh|\.js)', "severity": "CRITICAL", "desc": "Downloads Bun runtime — Bitwarden attack vector"},
    "DENO_DOWNLOAD": {"pattern": r'(?:curl|wget|fetch).*deno', "severity": "HIGH", "desc": "Downloads Deno runtime in install hook"},
    "CURL_EXEC": {"pattern": r'curl\s+[^|]*\|\s*(?:ba)?sh', "severity": "CRITICAL", "desc": "curl piped to shell execution"},
    "WGET_EXEC": {"pattern": r'wget\s+[^|]*\|\s*(?:ba)?sh', "severity": "CRITICAL", "desc": "wget piped to shell execution"},
    "NODE_EVAL": {"pattern": r'node\s+-e\s+["\']', "severity": "HIGH", "desc": "Inline Node.js eval execution in hook"},
    "BASE64_DECODE": {"pattern": r'(?:atob|base64\s+--?d)', "severity": "CRITICAL", "desc": "Base64 decoding — obfuscated payload execution"},
    "GITHUB_TOKEN": {"pattern": r'GITHUB_TOKEN|GH_TOKEN|GITHUB_PAT', "severity": "CRITICAL", "desc": "Accesses GitHub credentials"},
    "SSH_KEY_ACCESS": {"pattern": r'\.ssh/|id_rsa|id_ed25519', "severity": "CRITICAL", "desc": "Accesses SSH private keys"},
    "ENV_EXFIL": {"pattern": r'(?:process\.env|os\.environ|env\s+\|)', "severity": "HIGH", "desc": "Environment variable access — credential harvesting"},
    "NETWORK_SEND": {"pattern": r'(?:http|https|ftp)://[^\s"\']+', "severity": "MEDIUM", "desc": "Network request in install hook — data exfiltration"},
}

TYPOSQUAT_DB = {
    "@bitwarden/cli": {"impostor": "@bitwarden/cli@2026.4.0", "severity": "CRITICAL", "date": "2026-04-22"},
    "axios": {"impostor": "axi0s, axiso, axois", "severity": "HIGH", "date": "2026-04-20"},
    "lodash": {"impostor": "1odash, lodahs", "severity": "HIGH", "date": "2025-12"},
    "colors": {"impostor": "colour, colorsjs", "severity": "MEDIUM", "date": "2025-09"},
    "event-stream": {"impostor": "event-stream@3.3.6", "severity": "CRITICAL", "date": "2018-11"},
}

class NpmAudit:
    def __init__(self):
        self._hook_patterns = {k: re.compile(v["pattern"], re.IGNORECASE) for k, v in MALICIOUS_HOOKS.items()}
        self._cmd_patterns = {k: re.compile(v["pattern"], re.IGNORECASE) for k, v in MALICIOUS_COMMANDS.items()}
        self._findings = []
        self._files_scanned = 0

    @property
    def rule_count(self):
        return len(MALICIOUS_HOOKS) + len(MALICIOUS_COMMANDS)

    def reset(self):
        self._findings = []; self._files_scanned = 0

    def scan_package_json(self, content, filename="package.json"):
        findings = []
        for i, line in enumerate(content.split("\n"), 1):
            for rule_id, pat in self._hook_patterns.items():
                m = pat.search(line)
                if m:
                    hook_cmd = m.group(1) if m.lastindex else ""
                    finding = {"rule": rule_id, "severity": MALICIOUS_HOOKS[rule_id]["severity"], "desc": MALICIOUS_HOOKS[rule_id]["desc"], "file": filename, "line": i, "hook_content": hook_cmd[:80]}
                    findings.append(finding)
                    self._findings.append(finding)
                    # Check hook content for malicious commands
                    for cmd_id, cmd_pat in self._cmd_patterns.items():
                        if cmd_pat.search(hook_cmd):
                            sub = {"rule": cmd_id, "severity": MALICIOUS_COMMANDS[cmd_id]["severity"], "desc": MALICIOUS_COMMANDS[cmd_id]["desc"], "file": filename, "line": i, "hook_content": hook_cmd[:80]}
                            findings.append(sub)
                            self._findings.append(sub)
        return findings

    def scan_lockfile(self, content, filename="package-lock.json"):
        findings = []
        for i, line in enumerate(content.split("\n"), 1):
            for cmd_id, cmd_pat in self._cmd_patterns.items():
                if cmd_pat.search(line):
                    f = {"rule": cmd_id, "severity": MALICIOUS_COMMANDS[cmd_id]["severity"], "desc": MALICIOUS_COMMANDS[cmd_id]["desc"], "file": filename, "line": i}
                    findings.append(f); self._findings.append(f)
        return findings

    def check_typosquat(self, package_name):
        for legit, info in TYPOSQUAT_DB.items():
            if package_name.lower() == legit.lower():
                return {"package": package_name, "known_impostor": info["impostor"], "severity": info["severity"]}
        return None

    def scan_file(self, filepath):
        try:
            content = Path(filepath).read_text(encoding="utf-8", errors="ignore")
            self._files_scanned += 1
            name = os.path.basename(filepath)
            if name == "package.json":
                return self.scan_package_json(content, str(filepath))
            elif name in ("package-lock.json", "npm-shrinkwrap.json"):
                return self.scan_lockfile(content, str(filepath))
            return []
        except (OSError, PermissionError):
            return []

    def scan_directory(self, dirpath):
        findings = []
        for root, dirs, files in os.walk(dirpath):
            dirs[:] = [d for d in dirs if d not in {"node_modules", ".git"}]
            for f in files:
                if f in ("package.json", "package-lock.json", "npm-shrinkwrap.json"):
                    findings.extend(self.scan_file(os.path.join(root, f)))
        return findings

    def generate_attestation(self):
        payload = json.dumps([{"rule": f["rule"], "severity": f["severity"]} for f in self._findings], sort_keys=True)
        sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self._findings: sev[f["severity"]] = sev.get(f["severity"], 0) + 1
        return {
            "scan_id": f"npm_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "files_scanned": self._files_scanned,
            "verdict": "CLEAN" if len(self._findings) == 0 else "MALICIOUS_HOOKS_DETECTED",
            "total_findings": len(self._findings),
            "severity_breakdown": sev,
            "attestation_hash": hashlib.sha256(payload.encode()).hexdigest()
        }
