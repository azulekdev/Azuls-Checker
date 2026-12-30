#!/usr/bin/env python3
"""
Azuls Checker - static malware scanner for JAR / ZIP / DLL / EXE files.

Pure static analysis: the target is NEVER executed or loaded. Files are read as
bytes and parsed (ZIP entries, PE headers/imports/sections, Java class constant
pools, strings). Only concrete indicators drive the verdict, so clean files
almost never get accused:

    THREAT DETECTED  - webhook / hardcoded C2 address / injection chain / stealer pattern ...
    SUSPICIOUS       - dropper-like or packed-looking behaviour worth a manual look
    CLEAN            - nothing concrete found (NOT a guarantee the file is safe)

Usage:
    python azuls_checker.py                       open the GUI
    python azuls_checker.py FILE_OR_DIR ...       scan from the command line (CI friendly)
        --json                                    machine readable output
        --fail-on suspicious                      exit 1 on SUSPICIOUS too
    python azuls_checker.py --gui FILE ...        open the GUI with files preloaded

Exit codes (CLI): 0 clean, 1 suspicious (only with --fail-on suspicious),
2 threat detected, 3 nothing could be scanned.

Optional: `pip install tkinterdnd2` enables real drag & drop in the GUI.
"""
from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import io
import ipaddress
import json
import math
import os
import queue
import re
import struct
import sys
import threading
import zipfile
from urllib.parse import urlparse

try:  # the engine works without Tk (CI boxes, servers)
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
except Exception:  # pragma: no cover
    tk = ttk = filedialog = messagebox = None

try:  # optional: real drag & drop
    from tkinterdnd2 import TkinterDnD, DND_FILES
    DND_IMPORT_OK = True
except Exception:  # pragma: no cover
    TkinterDnD = DND_FILES = None
    DND_IMPORT_OK = False

VERSION = "2.0"

# ---------------------------------------------------------------------------
# Limits - protect the scanner itself from zip bombs and absurd inputs
# ---------------------------------------------------------------------------
MB = 1024 * 1024
MAX_FILE_BYTES = 400 * MB        # non-archive files bigger than this are skipped
MAX_ENTRY_BYTES = 128 * MB       # single archive entry
MAX_TOTAL_BYTES = 1024 * MB      # total decompressed bytes per top-level scan
MAX_ENTRIES = 20000              # entries inspected per archive
MAX_DEPTH = 4                    # archive-in-archive / PE-in-PE nesting
MAX_EMBEDDED_PES = 6
MAX_FINDINGS = 80                # per node, in the report

# ---------------------------------------------------------------------------
# Findings, nodes, verdicts
# ---------------------------------------------------------------------------
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
V_CLEAN, V_SUSP, V_THREAT = "CLEAN", "SUSPICIOUS", "THREAT DETECTED"
VERDICT_RANK = {V_CLEAN: 0, V_SUSP: 1, V_THREAT: 2}

# CRITICAL / HIGH findings => THREAT. These MEDIUM rules => SUSPICIOUS.
# Everything else is informational and never changes the verdict.
SUSPICIOUS_RULES = {
    "PE_DL_EXEC", "PE_PACKED", "B64_ZIP", "B64_CLASS", "B64_BLOB_NET",
    "JAVA_EXEC_NET", "JAVA_REMOTE_LOAD", "JAVA_SPY_NET", "CRED_PATH_NET",
    "ENCRYPTED_EXE", "ZIP_BOMB", "DOUBLE_EXT", "PAYLOAD_HOST", "DYNDNS_HOST",
    "PS_HIDDEN",
}


class Finding:
    __slots__ = ("sev", "title", "detail", "rule", "where")

    def __init__(self, sev, title, detail="", rule="", where=None):
        self.sev = sev
        self.title = title
        self.detail = str(detail)[:300]
        self.rule = rule
        self.where = list(where) if where else []

    def add_where(self, w):
        if w and w not in self.where and len(self.where) < 50:
            self.where.append(w)

    def to_dict(self):
        return {"severity": self.sev, "title": self.title, "detail": self.detail,
                "rule": self.rule, "where": self.where}


class ScanNode:
    """One scanned thing: a file on disk, or something found inside another file."""

    def __init__(self, name, kind="FILE", size=0):
        self.name = name
        self.kind = kind
        self.size = size
        self.sha256 = ""
        self.findings = []
        self.children = []
        self.info = []
        self.error = None

    def walk(self):
        yield self
        for c in self.children:
            yield from c.walk()

    def local_verdict(self):
        if any(f.sev in ("CRITICAL", "HIGH") for f in self.findings):
            return V_THREAT
        if any(f.rule in SUSPICIOUS_RULES for f in self.findings):
            return V_SUSP
        return V_CLEAN

    @property
    def verdict(self):
        worst = V_CLEAN
        for n in self.walk():
            v = n.local_verdict()
            if VERDICT_RANK[v] > VERDICT_RANK[worst]:
                worst = v
        return worst

    @property
    def score(self):
        total = 0
        for n in self.walk():
            for f in n.findings:
                if f.sev == "CRITICAL":
                    total += 50
                elif f.sev == "HIGH":
                    total += 30
                elif f.rule in SUSPICIOUS_RULES:
                    total += 15
        return min(total, 100)

    def to_dict(self):
        return {
            "name": self.name, "kind": self.kind, "size": self.size,
            "sha256": self.sha256, "verdict": self.verdict, "score": self.score,
            "info": self.info, "error": self.error,
            "findings": [f.to_dict() for f in sort_findings(self.findings)],
            "children": [c.to_dict() for c in self.children],
        }


def sort_findings(findings):
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.sev, 9), f.title))


class Ctx:
    """Per-scan state: progress callback + decompression budget."""

    def __init__(self, progress=None):
        self.progress = progress
        self.total_read = 0
        self.budget_warned = False

    def say(self, msg):
        if self.progress:
            try:
                self.progress(msg)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    ent = 0.0
    for c in collections.Counter(data).values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


_STR_CACHE = {}


def _str_res(n):
    r = _STR_CACHE.get(n)
    if r is None:
        r = (re.compile(rb"[\x20-\x7E\t]{%d,}" % n),
             re.compile(rb"(?:[\x20-\x7E]\x00){%d,}" % n))
        _STR_CACHE[n] = r
    return r


def extract_blob(data, min_len=6, cap=64 * MB):
    """All printable ASCII + UTF-16LE strings of a byte buffer, deduped, newline-joined."""
    a, u = _str_res(min_len)
    seen = set()
    out = []
    total = 0
    for m in a.finditer(data):
        s = m.group().decode("ascii", "replace")
        if s not in seen:
            seen.add(s)
            out.append(s)
            total += len(s) + 1
            if total > cap:
                break
    if total <= cap:
        for m in u.finditer(data):
            s = m.group().decode("utf-16le", "replace")
            if s not in seen:
                seen.add(s)
                out.append(s)
                total += len(s) + 1
                if total > cap:
                    break
    return "\n".join(out)


def _line_at(blob, pos):
    s = blob.rfind("\n", 0, pos) + 1
    e = blob.find("\n", pos)
    return blob[s:e if e != -1 else len(blob)]


# ---------------------------------------------------------------------------
# Indicator regexes / lists
# ---------------------------------------------------------------------------
URL_RE = re.compile(r"(?:https?|wss?|ftp)://[^\s\"'<>\\^`{}|]+", re.I)
_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
IP_PORT_RE = re.compile(r"(?<![\w.])(" + _IPV4 + r"):(\d{1,5})(?!\d)")
IP_RE = re.compile(r"(?<![\w.])(" + _IPV4 + r")(?!\w|\.\d)")
IPV4_FULL_RE = re.compile(r"^" + _IPV4 + r"$")
VERSIONISH_RE = re.compile(r"version|ver\.|build|assembly|copyright|release|\bv\d", re.I)

# Full webhook URLs with an embedded id + token (hardcoded exfil channel).
# Bare mentions (docs, libraries that *support* webhooks, discord.gg invites) do NOT match.
WEBHOOK_PATTERNS = (
    (re.compile(r"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d{5,}/[\w-]{8,}", re.I), "WEBHOOK_DISCORD"),
    (re.compile(r"https://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/\w{8,}", re.I), "WEBHOOK_SLACK"),
    (re.compile(r"api\.telegram\.org/bot\d{6,}:[\w-]{20,}", re.I), "WEBHOOK_TELEGRAM"),
)
EXFIL_HOST_RE = re.compile(
    r"(?:webhook\.site/[0-9a-f-]{8,}|[\w-]+\.canarytokens\.(?:com|org)|requestbin\.(?:com|net)/\w+)", re.I)
DYNDNS_RE = re.compile(
    r"\b(?:[\w-]+\.)+(?:duckdns\.org|no-ip\.(?:org|com|biz|info)|ddns\.net|hopto\.org|zapto\.org|"
    r"serveo\.net|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|loca\.lt|localtunnel\.me|"
    r"portmap\.io|myftp\.(?:org|biz)|servegame\.com|sytes\.net|ddnsking\.com)\b", re.I)
FAMILY_RE = re.compile(
    r"\b(?:njrat|darkcomet|quasarrat|asyncrat|remcos|agenttesla|formbook|poisonivy|nanocore|netwire|"
    r"warzonerat|blackshades|redline\s?stealer|raccoon\s?stealer|lumma\s?stealer|stealc|xworm)\b", re.I)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rebrand.ly",
              "shorturl.at", "tiny.cc", "ow.ly", "t.ly"}
IMAGE_URL_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".mp4", ".webm", ".mov"}
PAYLOAD_HOSTS_ANY = {"transfer.sh", "anonfiles.com", "gofile.io", "file.io", "temp.sh",
                     "catbox.moe", "files.catbox.moe", "0x0.st"}
PAYLOAD_HOSTS_RAW = {"pastebin.com", "www.pastebin.com", "hastebin.com", "ghostbin.com", "rentry.co", "paste.ee"}

# Domains that appear in countless legitimate jars/exes (licences, schemas, docs, mod platforms).
BENIGN_DOMAINS = (
    "apache.org", "w3.org", "oracle.com", "java.com", "sun.com", "openjdk.org", "openjdk.java.net",
    "eclipse.org", "jetbrains.com", "kotlinlang.org", "gnu.org", "opensource.org", "creativecommons.org",
    "mozilla.org", "mozilla.com", "wikipedia.org", "wikimedia.org", "ietf.org", "iana.org", "xml.org",
    "xmlsoap.org", "xmlpull.org", "json.org", "yaml.org", "slf4j.org", "qos.ch", "jcp.org",
    "github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org", "sourceforge.net",
    "maven.org", "sonatype.org", "sonatype.com", "gradle.org", "jitpack.io", "readthedocs.io",
    "mojang.com", "minecraft.net", "minecraftforge.net", "fabricmc.net", "quiltmc.org", "neoforged.net",
    "spigotmc.org", "papermc.io", "bukkit.org", "modrinth.com", "curseforge.com", "spongepowered.org",
    "enginehub.org", "bstats.org", "discord.gg", "discord.com", "discordapp.com", "xboxlive.com",
    "microsoft.com", "live.com", "windows.com", "google.com", "googleapis.com", "gstatic.com",
    "android.com", "paypal.com", "patreon.com", "ko-fi.com", "buymeacoffee.com", "youtube.com", "youtu.be",
    "twitter.com", "x.com", "reddit.com", "example.com", "example.org", "localhost",
)

# Third-party libraries that are routinely bundled/relocated inside jars. Their use of
# process/classloader/network APIs is expected, so it is ignored for the behaviour
# combination rules (strings such as webhooks/IPs inside them are still scanned).
LIB_SEGMENTS = (
    "/alessiodp/libby/", "/org/bstats/", "/bstats/", "/net/kyori/", "/com/google/gson/",
    "/com/google/common/", "/com/google/protobuf/", "/okhttp3/", "/okio/", "/org/apache/", "/org/slf4j/",
    "/org/yaml/snakeyaml/", "/org/snakeyaml/", "/com/zaxxer/hikari/", "/org/sqlite/", "/org/mariadb/",
    "/com/mysql/", "/org/postgresql/", "/io/netty/", "/org/jetbrains/", "/kotlin/", "/kotlinx/", "/scala/",
    "/javassist/", "/org/objectweb/asm/", "/net/bytebuddy/", "/org/spongepowered/", "/com/github/benmanes/caffeine/",
    "/com/sun/jna/", "/net/java/dev/jna/", "/org/jline/", "/org/joml/", "/it/unimi/dsi/fastutil/",
    "/com/fasterxml/jackson/", "/org/json/", "/com/typesafe/config/", "/redis/clients/", "/org/mongodb/",
    "/com/mongodb/", "/org/reactivestreams/", "/reactor/", "/org/lwjgl/", "/net/dv8tion/jda/",
    "/club/minnced/", "/com/neovisionaries/", "/org/jsoup/", "/org/h2/", "/org/hibernate/", "/org/dom4j/",
    "/org/checkerframework/", "/jakarta/", "/META-INF/versions/",
)

# Reading other applications' credential stores. 2+ distinct categories in one file/archive
# is the classic stealer fingerprint. Needles are lowercase with forward slashes.
def _n(s):
    return s.lower().replace("\\", "/")


CRED_CATEGORIES = {
    "Discord tokens": [_n(x) for x in (
        "Local Storage\\leveldb", "discordcanary", "discordptb",
        r"[\w-]{24}\.[\w-]{6}\.[\w-]{27}", r"mfa\.[\w-]{84}")],
    "Browser passwords/cookies": [_n(x) for x in (
        "User Data\\Default", "User Data\\Local State", "Mozilla\\Firefox\\Profiles", "key4.db",
        "logins.json", "cookies.sqlite", "Opera Stable")],
    "Crypto wallets": [_n(x) for x in (
        "wallet.dat", "Exodus\\exodus.wallet", "Electrum\\wallets", "nkbihfbeogaeaoehlefnkodbefgpgknn")],
    "Telegram session": [_n(x) for x in ("Telegram Desktop\\tdata",)],
    "Steam login": [_n(x) for x in ("loginusers.vdf",)],
    "Minecraft accounts": [_n(x) for x in (
        "launcher_accounts.json", "launcher_msa_credentials", "launcher_profiles.json")],
}

# Script / shell abuse patterns (applied to text of scripts, class constants, exe strings)
SCRIPT_PATTERNS = (
    ("PS_ENCODED", "HIGH", "PowerShell encoded command",
     re.compile(r"powershell(?:\.exe)?\b[^\n]{0,80}?\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I)),
    ("PS_DOWNLOAD_EXEC", "HIGH", "PowerShell download-and-execute",
     re.compile(r"(?:\.downloadstring|\.downloadfile|invoke-webrequest|invoke-restmethod|\biwr\b)"
                r"[^\n]{0,200}?(?:\biex\b|invoke-expression|start-process|\.exe\b)", re.I)),
    ("CERTUTIL_URLCACHE", "HIGH", "certutil used as a downloader",
     re.compile(r"certutil(?:\.exe)?\s+[^\n]{0,60}-urlcache", re.I)),
    ("BITSADMIN_TRANSFER", "HIGH", "bitsadmin used as a downloader",
     re.compile(r"bitsadmin(?:\.exe)?\s+/transfer", re.I)),
    ("MSHTA_REMOTE", "HIGH", "mshta executing a remote script",
     re.compile(r"mshta(?:\.exe)?\s+https?://", re.I)),
    ("REGSVR_REMOTE", "HIGH", "regsvr32 loading a remote scriptlet",
     re.compile(r"regsvr32[^\n]{0,60}/i:https?://", re.I)),
    ("PS_HIDDEN", "MEDIUM", "PowerShell launched hidden/non-interactive",
     re.compile(r"powershell(?:\.exe)?\b[^\n]{0,60}-w(?:indowstyle)?\s+hidden", re.I)),
)

B64_RE = re.compile(r"[A-Za-z0-9+/]{256,}={0,2}")
BENIGN_B64_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"OggS", b"RIFF", b"\x00\x00\x01\x00",
                    b"%PDF", b"\x1a\x45\xdf\xa3", b"wOFF", b"wOF2", b"\x00\x01\x00\x00")

WELL_KNOWN_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
                  "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15"}

DOC_EXTS = {".md", ".markdown", ".txt", ".html", ".htm", ".rst", ".adoc"}
DOC_BASENAMES = {"license", "licence", "notice", "readme", "changelog", "changes", "credits",
                 "authors", "copying", "contributing", "third-party", "thirdparty"}
MEDIA_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".ogg", ".mp3", ".wav",
              ".mp4", ".ttf", ".otf", ".woff", ".woff2", ".icns", ".psd"}
PE_EXTS = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi", ".mui", ".node",
           ".pyd", ".ax", ".tlb", ".winmd", ".com"}
DISGUISE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svg", ".txt", ".pdf",
                 ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".csv", ".json", ".xml",
                 ".log", ".mp3", ".mp4", ".wav", ".ogg", ".class", ".md", ".html", ".htm", ".ttf",
                 ".otf", ".lang", ".mcmeta", ".properties", ".yml", ".yaml", ".toml", ".cfg", ".conf"}
ARCHIVE_EXTS = {".jar", ".zip", ".war", ".ear", ".apk", ".aar", ".xpi", ".nupkg", ".whl", ".docx",
                ".xlsx", ".pptx", ".odt", ".ods", ".epub", ".mrpack", ".mcpack", ".mcaddon", ".kar", ".sar"}
EXEC_EXTS = {".exe", ".dll", ".jar", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".jse", ".wsf",
             ".hta", ".lnk", ".msi", ".com", ".cpl", ".sys"}
SCRIPT_EXTS = {".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".jse", ".wsf", ".hta", ".lnk"}
SCAN_EXTS = {".jar", ".zip", ".dll", ".exe", ".scr", ".sys", ".ocx", ".cpl", ".class", ".war", ".ear",
             ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".hta"}
DOUBLE_EXT_RE = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|mp[34]|zip|rar)\s*\.(?:exe|scr|com|bat|cmd|js|jse|vbs|vbe|ps1|jar|dll|lnk|hta)$",
    re.I)


def _public_ip(s):
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return bool(ip.is_global) and not ip.is_multicast and s not in WELL_KNOWN_IPS


def _benign_host(host):
    return any(host == d or host.endswith("." + d) for d in BENIGN_DOMAINS)


def _payload_host_hit(host, path):
    if os.path.splitext(path.lower())[1] in IMAGE_URL_EXTS:
        return False
    if host in ("cdn.discordapp.com", "media.discordapp.net"):
        return path.startswith("/attachments/")
    if host in PAYLOAD_HOSTS_RAW:
        return "/raw" in path or path.startswith("/r/")
    return host in PAYLOAD_HOSTS_ANY


def is_doc_like(name):
    low = name.lower().replace("\\", "/")
    base = low.rsplit("/", 1)[-1]
    return os.path.splitext(base)[1] in DOC_EXTS or base.split(".")[0] in DOC_BASENAMES


def is_library_path(entry_name):
    p = "/" + entry_name.replace("\\", "/")
    return any(seg in p for seg in LIB_SEGMENTS)


# ---------------------------------------------------------------------------
# String-level detection shared by PE files, class files, text entries ...
# ---------------------------------------------------------------------------
class StringScanner:
    def __init__(self):
        self._f = {}
        self._counts = collections.Counter()
        self.cred = {}          # category -> set(where)
        self.hosts = {}         # external host -> set(where)
        self.b64_generic = 0

    def _add(self, sev, title, detail, rule, where, cap=8):
        key = (sev, title, detail, rule)
        f = self._f.get(key)
        if f is None:
            if self._counts[rule] >= cap:
                return
            self._counts[rule] += 1
            f = self._f[key] = Finding(sev, title, detail, rule)
        f.add_where(where)

    def scan(self, blob, where=None, doc_like=False):
        if not blob:
            return
        low = blob.lower()

        # -- hardcoded webhooks / exfil endpoints -------------------------------------------
        sev_hook = "MEDIUM" if doc_like else "CRITICAL"
        if "webhook" in low or "hooks.slack" in low or "telegram" in low:
            for rx, rule in WEBHOOK_PATTERNS:
                for m in rx.finditer(blob):
                    self._add(sev_hook, "Webhook URL found", m.group(0), rule, where)
        if "webhook.site" in low or "canarytokens" in low or "requestbin" in low:
            for m in EXFIL_HOST_RE.finditer(blob):
                self._add("MEDIUM" if doc_like else "HIGH", "Data-exfiltration / canary endpoint",
                          m.group(0), "EXFIL_HOST", where)

        # -- IPs -----------------------------------------------------------------------------
        sev_ip = "MEDIUM" if doc_like else "HIGH"
        with_port = set()
        for m in IP_PORT_RE.finditer(blob):
            ip, port = m.group(1), int(m.group(2))
            if 1 <= port <= 65535 and _public_ip(ip):
                with_port.add(ip)
                self._add(sev_ip, "Hardcoded public IP:port address (possible C2)",
                          f"{ip}:{port}", "IP_PORT", where)
        if not doc_like:
            for m in IP_RE.finditer(blob):
                ip = m.group(1)
                if ip in with_port or not _public_ip(ip):
                    continue
                octets = ip.split(".")
                if octets.count("0") >= 2 or VERSIONISH_RE.search(_line_at(blob, m.start())):
                    continue  # looks like a version number
                self._add("LOW", "Public IP address string", ip, "IP_STRING", where, cap=5)

        # -- URLs ----------------------------------------------------------------------------
        if "://" in blob:
            for i, m in enumerate(URL_RE.finditer(blob)):
                if i >= 3000:
                    break
                url = m.group(0).rstrip(".,;:)]}>'\"")
                try:
                    pu = urlparse(url)
                    host = (pu.hostname or "").lower()
                    path = pu.path or ""
                except ValueError:
                    continue
                if not host:
                    continue
                if IPV4_FULL_RE.match(host):
                    if _public_ip(host):
                        self._add(sev_ip, "URL points to a raw public IP address", url, "URL_RAW_IP", where)
                    continue
                if _payload_host_hit(host, path):
                    self._add("MEDIUM", "Remote payload-hosting URL", url, "PAYLOAD_HOST", where)
                    continue
                if _benign_host(host):
                    continue
                if host in SHORTENERS:
                    self._add("LOW", "URL shortener", url, "URL_SHORTENER", where, cap=5)
                    continue
                self.hosts.setdefault(host, set()).add(where or "")

        if doc_like:
            self._scan_b64(blob, where, doc_like=True)   # an EXE hidden in a .txt is never legitimate
            return

        # -- dynamic DNS / tunnel hosts (typical RAT C2) -----------------------------------
        for m in DYNDNS_RE.finditer(blob):
            self._add("MEDIUM", "Dynamic-DNS or tunnel host (common for RAT C2)", m.group(0), "DYNDNS_HOST", where)

        # -- credential-store paths ----------------------------------------------------------
        norm = low.replace("\\", "/")
        for cat, needles in CRED_CATEGORIES.items():
            if any(n in norm for n in needles):
                self.cred.setdefault(cat, set()).add(where or "")

        # -- shell / script abuse ------------------------------------------------------------
        if "powershell" in low or "certutil" in low or "bitsadmin" in low or "mshta" in low \
                or "regsvr32" in low or "downloadstring" in low or "invoke-webrequest" in low or "iwr" in low:
            for rule, sev, title, rx in SCRIPT_PATTERNS:
                m = rx.search(blob)
                if m:
                    self._add(sev, title, m.group(0)[:160], rule, where)

        # -- known family names --------------------------------------------------------------
        m = FAMILY_RE.search(blob)
        if m:
            self._add("LOW", "Known malware family name in strings", m.group(0), "FAMILY_NAME", where, cap=3)

        # -- encoded payloads ----------------------------------------------------------------
        self._scan_b64(blob, where)

    def _scan_b64(self, blob, where, doc_like=False):
        for i, m in enumerate(B64_RE.finditer(blob)):
            if i >= 30:
                break
            s = m.group(0)
            ctx = blob[max(0, m.start() - 40):m.start()].lower()
            if "base64," in ctx or "begin" in ctx:
                continue  # data URI / PEM block
            try:
                head = base64.b64decode(s[:96])
            except Exception:
                continue
            if head[:2] == b"MZ":
                self._add("HIGH", "Base64-encoded Windows executable", f"{len(s)} chars", "B64_PE", where)
            elif doc_like:
                continue
            elif head[:4] == b"PK\x03\x04":
                self._add("MEDIUM", "Base64-encoded ZIP/JAR payload", f"{len(s)} chars", "B64_ZIP", where)
            elif head[:4] == b"\xca\xfe\xba\xbe":
                self._add("MEDIUM", "Base64-encoded Java class", f"{len(s)} chars", "B64_CLASS", where)
            elif len(s) >= 1500 and len(set(s[:512])) >= 40 and not head.startswith(BENIGN_B64_MAGIC):
                try:
                    dec = base64.b64decode(s[:5460])
                except Exception:
                    continue
                if entropy(dec[:4096]) > 7.0:
                    self.b64_generic += 1

    def finish(self, has_net, out):
        """Turn aggregated state into findings and append everything to `out`."""
        if len(self.cred) >= 2:
            wh = set()
            for s in self.cred.values():
                wh |= s
            out.append(Finding("HIGH", "Credential-store access (stealer pattern)",
                               "; ".join(sorted(self.cred)), "CRED_STEALER", sorted(w for w in wh if w)))
        elif len(self.cred) == 1:
            cat, wh = next(iter(self.cred.items()))
            if has_net:
                out.append(Finding("MEDIUM", f"References {cat} data and has network access", cat,
                                   "CRED_PATH_NET", sorted(w for w in wh if w)))
            else:
                out.append(Finding("LOW", f"References {cat} data paths", cat, "CRED_PATH",
                                   sorted(w for w in wh if w)))
        if self.b64_generic and has_net:
            out.append(Finding("MEDIUM", "Large encoded/encrypted blob next to networking code",
                               f"{self.b64_generic} blob(s)", "B64_BLOB_NET"))
        if self.hosts:
            hosts = sorted(self.hosts, key=lambda h: (-len(self.hosts[h]), h))
            more = f" (+{len(hosts) - 12} more)" if len(hosts) > 12 else ""
            out.append(Finding("LOW", "External hosts referenced (not on the benign list)",
                               ", ".join(hosts[:12]) + more, "EXT_HOSTS"))
        out.extend(self._f.values())


# ---------------------------------------------------------------------------
# PE (EXE / DLL) parser - pure structure reading
# ---------------------------------------------------------------------------
class PEInfo:
    ARCH = {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64", 0x1C0: "ARM", 0x1C4: "ARM"}

    def __init__(self):
        self.data = b""
        self.is_pe = False
        self.error = None
        self.machine = None
        self.characteristics = 0
        self.is_dll = False
        self.pe32_plus = False
        self.entry_rva = 0
        self.image_base = 0
        self.size_of_headers = 0
        self.data_dirs = []
        self.sections = []
        self.imports = []     # (dll, func)
        self.exports = []

    @classmethod
    def from_bytes(cls, data):
        self = cls()
        self.data = data
        try:
            self._parse()
        except (struct.error, IndexError, ValueError) as e:
            if not self.error:
                self.error = f"truncated or malformed PE: {e}"
        return self

    def arch_name(self):
        return self.ARCH.get(self.machine, hex(self.machine) if self.machine is not None else "?")

    def rva_to_offset(self, rva):
        for s in self.sections:
            va = s["VirtualAddress"]
            span = s["VirtualSize"] or s["SizeOfRawData"]
            if va <= rva < va + max(span, 1):
                off = rva - va
                if off < s["SizeOfRawData"]:
                    pos = s["PointerToRawData"] + off
                    return pos if pos < len(self.data) else None
                return None
        if rva < self.size_of_headers and rva < len(self.data):
            return rva
        return None

    def _cstr(self, off, limit=256):
        if off is None or off >= len(self.data):
            return ""
        end = self.data.find(b"\x00", off, off + limit)
        return self.data[off:end if end != -1 else off + limit].decode("latin1", "replace")

    def _parse(self):
        d, n = self.data, len(self.data)
        if n < 0x40 or d[:2] != b"MZ":
            self.error = "not a PE file (no MZ signature)"
            return
        e = struct.unpack_from("<I", d, 0x3C)[0]
        if e < 0x40 or e + 24 > n:
            self.error = "invalid PE header offset"
            return
        if d[e:e + 4] != b"PE\x00\x00":
            self.error = "not a PE file (no PE signature)"
            return
        self.is_pe = True
        coff = e + 4
        machine, nsec, _ts, _sp, _ns, size_opt, chars = struct.unpack_from("<HHIIIHH", d, coff)
        self.machine, self.characteristics = machine, chars
        self.is_dll = bool(chars & 0x2000)
        opt = coff + 20
        magic = struct.unpack_from("<H", d, opt)[0]
        if magic not in (0x10B, 0x20B):
            self.error = "unknown optional-header magic"
            return
        self.pe32_plus = magic == 0x20B
        self.entry_rva = struct.unpack_from("<I", d, opt + 16)[0]
        self.size_of_headers = struct.unpack_from("<I", d, opt + 60)[0]
        if self.pe32_plus:   # NOTE: PE32+ has NumberOfRvaAndSizes at +108 and the directories at +112
            self.image_base = struct.unpack_from("<Q", d, opt + 24)[0]
            nrva_off, dd_off = opt + 108, opt + 112
        else:
            self.image_base = struct.unpack_from("<I", d, opt + 28)[0]
            nrva_off, dd_off = opt + 92, opt + 96
        nrva = min(struct.unpack_from("<I", d, nrva_off)[0], 16)
        for i in range(nrva):
            o = dd_off + i * 8
            if o + 8 > n:
                break
            self.data_dirs.append(struct.unpack_from("<II", d, o))
        sec_start = opt + size_opt
        for i in range(min(nsec, 96)):
            so = sec_start + i * 40
            if so + 40 > n:
                break
            name = d[so:so + 8].split(b"\x00", 1)[0].decode("latin1", "replace")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", d, so + 8)
            ch = struct.unpack_from("<I", d, so + 36)[0]
            self.sections.append({"Name": name, "VirtualSize": vsize, "VirtualAddress": vaddr,
                                  "SizeOfRawData": rawsize, "PointerToRawData": rawptr,
                                  "Characteristics": ch})
        try:
            self._parse_imports()
            self._parse_exports()
        except (struct.error, IndexError, ValueError):
            pass  # keep whatever was parsed so far

    def _dd(self, idx):
        return self.data_dirs[idx] if idx < len(self.data_dirs) else (0, 0)

    def _parse_imports(self):
        rva, size = self._dd(1)
        if not rva or not size:
            return
        off = self.rva_to_offset(rva)
        if off is None:
            return
        d, n = self.data, len(self.data)
        ptr = 8 if self.pe32_plus else 4
        fmt = "<Q" if self.pe32_plus else "<I"
        for idx in range(512):
            do = off + idx * 20
            if do + 20 > n:
                break
            oft, _t, _fc, name_rva, ft = struct.unpack_from("<IIIII", d, do)
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            dll = self._cstr(self.rva_to_offset(name_rva), 128)
            thunk = self.rva_to_offset(oft or ft)
            if thunk is None:
                continue
            for t in range(20000):
                eo = thunk + t * ptr
                if eo + ptr > n:
                    break
                val = struct.unpack_from(fmt, d, eo)[0]
                if val == 0:
                    break
                if val & (1 << (ptr * 8 - 1)):
                    func = f"ordinal_{val & 0xFFFF}"
                else:
                    ioff = self.rva_to_offset(val)      # IMAGE_IMPORT_BY_NAME: 2-byte hint + name
                    func = self._cstr(ioff + 2, 200) if ioff is not None else ""
                if dll and func:
                    self.imports.append((dll, func))

    def _parse_exports(self):
        rva, size = self._dd(0)
        if not rva or not size:
            return
        off = self.rva_to_offset(rva)
        if off is None or off + 40 > len(self.data):
            return
        (_c, _t, _mj, _mn, _nm, _base, _nf, num_names, _af, addr_names, _ao) = struct.unpack_from("<IIHHIIIIIII", self.data, off)
        names_off = self.rva_to_offset(addr_names)
        if names_off is None:
            return
        for i in range(min(num_names, 4000)):
            if names_off + i * 4 + 4 > len(self.data):
                break
            nrva = struct.unpack_from("<I", self.data, names_off + i * 4)[0]
            s = self._cstr(self.rva_to_offset(nrva), 200)
            if s:
                self.exports.append(s)

    def is_dotnet(self):
        rva, size = self._dd(14)
        return bool(rva and size)

    def overlay(self):
        """(offset, length) of data after the last section, minus the Authenticode blob."""
        if not self.sections:
            return 0, 0
        end = max(s["PointerToRawData"] + s["SizeOfRawData"] for s in self.sections if s["SizeOfRawData"])
        total = len(self.data)
        length = total - end
        cert_off, cert_size = self._dd(4)
        if cert_off >= end - 8 and cert_off + cert_size <= total:
            length -= cert_size
        return (end, length) if length > 0 else (0, 0)


def valid_pe_header(data):
    if len(data) < 0x44 or data[:2] != b"MZ":
        return False
    e = struct.unpack_from("<I", data, 0x3C)[0]
    return 0x40 <= e <= len(data) - 4 and data[e:e + 4] == b"PE\x00\x00"


def find_embedded_pes(data, start=1024, limit=MAX_EMBEDDED_PES):
    out = []
    pos = data.find(b"MZ", start)
    tries = 0
    while pos != -1 and tries < 20000 and len(out) < limit:
        tries += 1
        if pos + 0x40 <= len(data):
            e = struct.unpack_from("<I", data, pos + 0x3C)[0]
            if 0x40 <= e <= 0x400 and pos + e + 4 <= len(data) and data[pos + e:pos + e + 4] == b"PE\x00\x00":
                out.append(pos)
        pos = data.find(b"MZ", pos + 2)
    return out


NET_DLLS = {"wininet.dll", "ws2_32.dll", "wsock32.dll", "winhttp.dll", "urlmon.dll"}
INJ_ALLOC = {"virtualallocex", "ntallocatevirtualmemory", "zwallocatevirtualmemory"}
INJ_WRITE = {"writeprocessmemory", "ntwritevirtualmemory", "zwwritevirtualmemory"}
INJ_EXEC = {"createremotethread", "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread",
            "queueuserapc", "ntqueueapcthread", "setthreadcontext", "ntsetcontextthread"}
HOLLOW_UNMAP = {"ntunmapviewofsection", "zwunmapviewofsection"}
HOLLOW_RESUME = {"resumethread", "ntresumethread", "setthreadcontext", "ntsetcontextthread"}
DL_APIS = {"urldownloadtofile", "urldownloadtocachefile"}
EXEC_APIS = {"shellexecute", "shellexecuteex", "winexec", "createprocess", "createprocessasuser",
             "createprocesswithlogon"}
PACKER_SECTIONS = {
    "upx0", "upx1", "upx2", ".upx0", ".upx1", ".aspack", ".adata", "aspack", "petite", ".petite",
    ".themida", "themida", "vmp0", "vmp1", ".vmp0", ".vmp1", "vmprotect", ".mpress1", ".mpress2",
    "mpress1", "mpress2", ".nsp0", ".nsp1", ".nsp2", "nsp0", "nsp1", "nsp2", "pec1", "pec2",
    "pecompact2", "pebundle", ".enigma1", ".enigma2", "obsidium", "fsg!", ".rmnet", "rlpack", ".perplex"}


def _norm_imports(pe):
    imp, dlls = set(), set()
    for dll, fn in pe.imports:
        low = fn.lower()
        imp.add(low)
        if len(low) > 3 and low[-1] in "aw":      # CreateProcessW -> createprocess
            imp.add(low[:-1])
        dlls.add(dll.lower())
    return imp, dlls


def analyze_pe_structure(pe, node):
    """Import/section/overlay based findings. Returns True if the binary has networking imports."""
    f = node.findings
    imp, dlls = _norm_imports(pe)
    net_dlls = sorted(dlls & NET_DLLS)
    has_net = bool(net_dlls)
    if net_dlls:
        f.append(Finding("INFO", "Networking DLLs imported", ", ".join(net_dlls), "PE_NET"))

    alloc, write, ex = imp & INJ_ALLOC, imp & INJ_WRITE, imp & INJ_EXEC
    if alloc and write and ex:
        f.append(Finding("HIGH", "Process-injection import chain (alloc + write + remote execute)",
                         ", ".join(sorted(alloc | write | ex)), "PE_INJECT_CHAIN"))
    elif (imp & HOLLOW_UNMAP) and write and (imp & HOLLOW_RESUME):
        f.append(Finding("HIGH", "Process-hollowing import chain",
                         ", ".join(sorted((imp & HOLLOW_UNMAP) | write | (imp & HOLLOW_RESUME))), "PE_HOLLOWING"))
    elif (alloc and write) or (write and ex):
        f.append(Finding("MEDIUM", "Partial process-injection APIs imported (not a full chain)",
                         ", ".join(sorted(alloc | write | ex)), "PE_INJECT_PARTIAL"))

    dl, ex_api = imp & DL_APIS, imp & EXEC_APIS
    if dl and ex_api:
        f.append(Finding("MEDIUM", "Download-to-disk + execute APIs imported (dropper pattern)",
                         ", ".join(sorted(dl | ex_api)), "PE_DL_EXEC"))

    hook, keys = imp & {"setwindowshookex"}, imp & {"getasynckeystate", "getkeystate", "getkeyboardstate"}
    if hook and keys:
        f.append(Finding("LOW", "Keyboard hooking APIs imported", ", ".join(sorted(hook | keys)), "PE_KEYHOOK"))

    dotnet = pe.is_dotnet()
    if dotnet:
        f.append(Finding("INFO", ".NET assembly", "managed code - IL not analysed deeply", "PE_DOTNET"))

    # sections: packers / entropy / W+X
    packer_names, hot, wx = [], [], []
    for s in pe.sections:
        nm = s["Name"]
        ch = s["Characteristics"]
        is_exec = bool(ch & 0x20000000) or bool(ch & 0x20)
        if nm.lower() in PACKER_SECTIONS:
            packer_names.append(nm)
        if s["PointerToRawData"] and s["SizeOfRawData"] >= 1024 and is_exec:
            raw = pe.data[s["PointerToRawData"]:s["PointerToRawData"] + min(s["SizeOfRawData"], MB)]
            ent = entropy(raw)
            if ent > 7.2:
                hot.append(f"{nm} ({ent:.2f})")
        if (ch & 0x80000000) and (ch & 0x20000000):
            wx.append(nm)
    few_imports = len(pe.imports) <= 25
    if (packer_names or hot) and few_imports and not dotnet:
        bits = []
        if packer_names:
            bits.append("packer sections: " + ", ".join(packer_names))
        if hot:
            bits.append("high-entropy code: " + ", ".join(hot))
        f.append(Finding("MEDIUM", "Executable looks packed/encrypted (few imports)",
                         "; ".join(bits) + f"; {len(pe.imports)} imports", "PE_PACKED"))
    else:
        if packer_names:
            f.append(Finding("LOW", "Packer/protector section names", ", ".join(packer_names), "PE_PACKER_NAMES"))
        if hot:
            f.append(Finding("LOW", "High-entropy code section", ", ".join(hot), "PE_ENTROPY"))
    if wx:
        f.append(Finding("LOW", "Writable+executable section(s)", ", ".join(wx), "PE_WX"))

    if pe.entry_rva and pe.sections and not any(
            s["VirtualAddress"] <= pe.entry_rva < s["VirtualAddress"] + max(s["VirtualSize"], s["SizeOfRawData"])
            for s in pe.sections):
        f.append(Finding("MEDIUM", "Entry point outside all sections", hex(pe.entry_rva), "PE_EP_OUTSIDE"))
    return has_net


# ---------------------------------------------------------------------------
# Java class files (constant-pool parser) + behaviour combinations
# ---------------------------------------------------------------------------
class ClassRec:
    __slots__ = ("utf8", "classes", "methods", "mnames")


def parse_class_file(data):
    """Parse only the constant pool. Returns ClassRec or None if it is not a parsable class."""
    if len(data) < 10 or data[:4] != b"\xCA\xFE\xBA\xBE":
        return None
    try:
        count = struct.unpack_from(">H", data, 8)[0]
        pos = 10
        utf8, class_idx, nat, mrefs = {}, {}, {}, []
        i = 1
        while i < count:
            tag = data[pos]
            pos += 1
            if tag == 1:
                ln = struct.unpack_from(">H", data, pos)[0]
                pos += 2
                utf8[i] = data[pos:pos + ln].decode("utf-8", "replace")
                pos += ln
            elif tag in (3, 4):
                pos += 4
            elif tag in (5, 6):
                pos += 8
                i += 1
            elif tag == 7:
                class_idx[i] = struct.unpack_from(">H", data, pos)[0]
                pos += 2
            elif tag in (8, 16, 19, 20):
                pos += 2
            elif tag in (9, 10, 11):
                c, nt = struct.unpack_from(">HH", data, pos)
                pos += 4
                if tag in (10, 11):
                    mrefs.append((c, nt))
            elif tag == 12:
                nat[i] = struct.unpack_from(">HH", data, pos)
                pos += 4
            elif tag == 15:
                pos += 3
            elif tag in (17, 18):
                pos += 4
            else:
                return None
            i += 1
        rec = ClassRec()
        rec.utf8 = list(utf8.values())
        rec.classes = {utf8.get(ni, "") for ni in class_idx.values()}
        methods = set()
        for c, nt in mrefs:
            cls = utf8.get(class_idx.get(c, 0), "")
            name = utf8.get(nat.get(nt, (0, 0))[0], "")
            methods.add((cls, name))
        rec.methods = methods
        rec.mnames = {m for _, m in methods}
        return rec
    except (struct.error, IndexError):
        return None


JAVA_EXEC = {("java/lang/Runtime", "exec"), ("java/lang/ProcessBuilder", "start"),
             ("java/lang/ProcessBuilder", "<init>")}
JAVA_LOAD_EXACT = {("java/net/URLClassLoader", "<init>"), ("java/net/URLClassLoader", "newInstance"),
                   ("sun/misc/Unsafe", "defineAnonymousClass"),
                   ("java/lang/invoke/MethodHandles$Lookup", "defineClass")}
NET_CLASSES = {"java/net/Socket", "java/net/URL", "java/net/HttpURLConnection", "java/net/URLConnection",
               "java/net/http/HttpClient", "java/net/DatagramSocket", "javax/net/ssl/HttpsURLConnection",
               "okhttp3/OkHttpClient", "java/nio/channels/SocketChannel"}
SHELL_STR_RE = re.compile(
    r"\b(?:cmd(?:\.exe)?\s+/c|powershell(?:\.exe)?|/bin/(?:ba)?sh|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil)\b",
    re.I)


def _names(lst, n=3):
    return ", ".join(lst[:n]) + (f" (+{len(lst) - n} more)" if len(lst) > n else "")


def analyze_classes(recs):
    """recs: [(entry_name, ClassRec)]. Returns (findings, has_net_in_non_library_code)."""
    out = []
    lib = [r for r in recs if is_library_path(r[0])]
    own = [r for r in recs if not is_library_path(r[0])]
    exec_c, load_c, net_c, spy_c = [], [], [], []
    for name, rec in own:
        if rec.methods & JAVA_EXEC:
            exec_c.append(name)
        if (rec.methods & JAVA_LOAD_EXACT) or "defineClass" in rec.mnames:
            load_c.append(name)
        if rec.classes & NET_CLASSES:
            net_c.append(name)
        if ("java/awt/Robot", "createScreenCapture") in rec.methods or \
                any("jnativehook/GlobalScreen" in c for c in rec.classes):
            spy_c.append(name)
    has_net = bool(net_c)
    shell = bool(exec_c) and any(SHELL_STR_RE.search("\n".join(rec.utf8)) for _, rec in own)

    if lib:
        out.append(Finding("INFO", "Bundled library classes (API usage ignored for behaviour rules)",
                           f"{len(lib)} of {len(recs)} classes", "LIB_CLASSES"))
    if exec_c and has_net and shell:
        out.append(Finding("MEDIUM", "Runs shell commands and has network access", _names(exec_c),
                           "JAVA_EXEC_NET", exec_c[:10]))
    elif exec_c and has_net:
        out.append(Finding("LOW", "Can start OS processes and use the network", _names(exec_c),
                           "JAVA_EXEC_NET_WEAK", exec_c[:10]))
    elif exec_c:
        out.append(Finding("INFO", "Starts OS processes (Runtime.exec / ProcessBuilder)", _names(exec_c),
                           "JAVA_EXEC", exec_c[:10]))
    if load_c and has_net:
        out.append(Finding("MEDIUM", "Defines/loads classes at runtime in network-capable code",
                           _names(load_c), "JAVA_REMOTE_LOAD", load_c[:10]))
    elif load_c:
        out.append(Finding("INFO", "Loads classes dynamically (defineClass / URLClassLoader)",
                           _names(load_c), "JAVA_DYNAMIC_LOAD", load_c[:10]))
    if spy_c and has_net:
        out.append(Finding("MEDIUM", "Screen capture / global key hook plus network access",
                           _names(spy_c), "JAVA_SPY_NET", spy_c[:10]))
    elif spy_c:
        out.append(Finding("LOW", "Screen capture / global key hook", _names(spy_c), "JAVA_SPY", spy_c[:10]))
    return out, has_net


# ---------------------------------------------------------------------------
# Script text
# ---------------------------------------------------------------------------
def check_entry_name(name):
    out = []
    norm = name.replace("\\", "/")
    parts = norm.split("/")
    if ".." in parts or norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        out.append(Finding("HIGH", "Archive entry escapes the extraction folder (Zip Slip)", name, "ZIP_SLIP"))
    if DOUBLE_EXT_RE.search(parts[-1]):
        out.append(Finding("MEDIUM", "Deceptive double file extension", name, "DOUBLE_EXT"))
    return out


# ---------------------------------------------------------------------------
# Node filling: dispatch on file CONTENT (magic bytes), never on the extension alone
# ---------------------------------------------------------------------------
def sniff(data):
    h = data[:4]
    if h[:2] == b"MZ" and valid_pe_header(data):
        return "pe"
    if h in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if h == b"\xCA\xFE\xBA\xBE" and len(data) >= 8 and struct.unpack(">H", data[6:8])[0] >= 45:
        return "class"
    return "other"


def fill_node(node, data, depth, ctx, name_hint=""):
    node.size = node.size or len(data)
    kind = sniff(data)
    if kind == "pe":
        fill_pe(node, data, depth, ctx)
    elif kind == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                scan_zip(zf, node, depth, ctx)
        except zipfile.BadZipFile as e:
            node.kind = "ZIP (corrupt)"
            node.info.append(f"archive structure is corrupt ({e}); scanned as raw bytes")
            fill_generic(node, data, name_hint)
    elif kind == "class":
        fill_class(node, data)
    else:
        fill_generic(node, data, name_hint)


def _safe_fill(node, data, depth, ctx, name_hint=""):
    try:
        fill_node(node, data, depth, ctx, name_hint)
    except Exception as e:  # a scanner must never crash on hostile input
        node.error = f"internal scanner error: {type(e).__name__}: {e}"


def fill_generic(node, data, name_hint=""):
    node.kind = node.kind if node.kind not in ("FILE", "") else "Other file"
    ss = StringScanner()
    ss.scan(extract_blob(data), None, doc_like=is_doc_like(name_hint or node.name))
    ss.finish(False, node.findings)


def fill_class(node, data):
    node.kind = "Java class"
    rec = parse_class_file(data)
    ss = StringScanner()
    if rec is None:
        node.info.append("class file could not be parsed; scanned as raw bytes")
        ss.scan(extract_blob(data))
        ss.finish(False, node.findings)
        return
    ss.scan("\n".join(rec.utf8))
    fs, has_net = analyze_classes([(node.name, rec)])
    node.findings.extend(fs)
    ss.finish(has_net, node.findings)


def fill_pe(node, data, depth, ctx):
    pe = PEInfo.from_bytes(data)
    node.kind = f"PE {pe.arch_name()} {'DLL' if pe.is_dll else 'EXE'}"
    if pe.error and not pe.imports:
        node.info.append(f"PE note: {pe.error}")
    node.info.append(f"Sections: {len(pe.sections)}   Entry point: {hex(pe.entry_rva)}   Image base: {hex(pe.image_base)}")
    if pe.imports:
        dlls = sorted({d for d, _ in pe.imports}, key=str.lower)
        node.info.append(f"Imports: {len(pe.imports)} functions from {len(dlls)} DLLs ({', '.join(dlls[:6])}{'...' if len(dlls) > 6 else ''})")
    if pe.exports:
        node.info.append(f"Exports: {len(pe.exports)} functions")
    has_net = analyze_pe_structure(pe, node)

    ss = StringScanner()
    ss.scan(extract_blob(data), None)
    ss.finish(has_net, node.findings)

    ov_off, ov_len = pe.overlay()
    if ov_len > 0:
        node.info.append(f"Overlay: {ov_len} bytes appended after the last section")

    # PE images hidden inside this PE (droppers) and archives appended to it (self-extractors)
    if depth + 1 <= MAX_DEPTH:
        for pos in find_embedded_pes(data):
            child = ScanNode(f"<embedded PE @ {hex(pos)}>", "FILE", 0)
            chunk = data[pos:pos + 64 * MB]
            child.size = len(chunk)
            child.sha256 = sha256_hex(chunk)
            node.findings.append(Finding("MEDIUM", "Embedded PE image found inside this file",
                                         f"offset {hex(pos)}", "EMBEDDED_PE"))
            ctx.say(f"Scanning embedded PE @ {hex(pos)}")
            _safe_fill(child, chunk, depth + 1, ctx)
            node.children.append(child)
        try:
            if ov_len > 22 and zipfile.is_zipfile(io.BytesIO(data)):
                child = ScanNode("<ZIP archive appended to this file>", "FILE", len(data))
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    scan_zip(zf, child, depth + 1, ctx)
                node.findings.append(Finding("INFO", "A ZIP archive is appended to this executable",
                                             "self-extractor style", "PE_APPENDED_ZIP"))
                node.children.append(child)
        except Exception as e:
            node.info.append(f"appended archive not readable: {e}")


def _read_entry(zf, info, ctx):
    if info.file_size > MAX_ENTRY_BYTES:
        return None, f"larger than {MAX_ENTRY_BYTES // MB} MB"
    if ctx.total_read + info.file_size > MAX_TOTAL_BYTES:
        return None, "total decompression budget used up"
    try:
        with zf.open(info) as fh:
            data = fh.read(MAX_ENTRY_BYTES + 1)
    except Exception as e:
        return None, f"unreadable ({type(e).__name__}: {e})"
    if len(data) > MAX_ENTRY_BYTES:
        return None, "real size exceeds the declared size"
    ctx.total_read += len(data)
    return data, None


def scan_zip(zf, node, depth, ctx):
    node.kind = "ZIP/JAR archive"
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        node.findings.append(Finding("MEDIUM", "Archive has an unusual number of entries",
                                     f"{len(infos)} (first {MAX_ENTRIES} inspected)", "ARCHIVE_MANY"))
        infos = infos[:MAX_ENTRIES]

    ss = StringScanner()
    if zf.comment:
        ss.scan(extract_blob(zf.comment, 4), "<zip comment>")
    counts = collections.Counter()
    classes, enc_exec, scripts, skipped = [], [], [], []
    clean_names = []

    for info in infos:
        name = info.filename
        if name.endswith("/"):
            continue
        counts["files"] += 1
        node.findings.extend(check_entry_name(name))
        base = name.replace("\\", "/").rsplit("/", 1)[-1]
        ext = os.path.splitext(base.lower())[1]

        if info.flag_bits & 0x1:  # encrypted: contents cannot be inspected
            counts["encrypted"] += 1
            if ext in EXEC_EXTS:
                enc_exec.append(name)
            continue
        ratio = info.file_size / max(info.compress_size, 1)
        if info.file_size > 64 * MB and ratio > 200:
            node.findings.append(Finding("MEDIUM", "Possible zip bomb (huge expansion ratio)",
                                         f"{name}: {info.file_size // MB} MB, ratio {ratio:.0f}:1", "ZIP_BOMB"))
            continue
        data, why = _read_entry(zf, info, ctx)
        if data is None:
            skipped.append(f"{name} ({why})")
            continue

        kind = sniff(data)
        if kind == "pe" and ext not in PE_EXTS:
            sev = "HIGH" if ext in DISGUISE_EXTS else "MEDIUM"
            node.findings.append(Finding(sev, f"Windows executable stored under a '{ext or 'no'}' extension",
                                         name, "DISGUISED_EXE" if sev == "HIGH" else "ODD_EXE_NAME"))
        elif kind == "zip" and ext in DISGUISE_EXTS:
            node.findings.append(Finding("MEDIUM", f"Archive disguised as '{ext}' file", name, "DISGUISED_ZIP"))

        if kind in ("pe", "zip"):
            counts["pe" if kind == "pe" else "archives"] += 1
            if depth + 1 > MAX_DEPTH:
                node.findings.append(Finding("MEDIUM", "Nested too deeply - entry not scanned", name, "NEST_DEPTH"))
                continue
            child = ScanNode(name, "FILE", len(data))
            child.sha256 = sha256_hex(data)
            ctx.say(f"Scanning {name}")
            _safe_fill(child, data, depth + 1, ctx, name)
            node.children.append(child)
            continue
        if kind == "class":
            counts["classes"] += 1
            rec = parse_class_file(data)
            if rec is None:
                ss.scan(extract_blob(data), name)
            else:
                classes.append((name, rec))
                ss.scan("\n".join(rec.utf8), name)
            continue
        if ext in MEDIA_EXTS:
            counts["media"] += 1
            continue
        counts["other"] += 1
        if ext in SCRIPT_EXTS:
            scripts.append(name)
        blob = extract_blob(data)
        if blob:
            ss.scan(blob, name, doc_like=is_doc_like(name))

    class_findings, has_net = analyze_classes(classes)
    node.findings.extend(class_findings)
    ss.finish(has_net, node.findings)

    if enc_exec:
        node.findings.append(Finding("MEDIUM", "Password-protected executable content (cannot be scanned)",
                                     _names(enc_exec), "ENCRYPTED_EXE", enc_exec[:10]))
    elif counts["encrypted"]:
        node.findings.append(Finding("LOW", "Password-protected entries (cannot be scanned)",
                                     f"{counts['encrypted']} entries", "ENCRYPTED"))
    if scripts:
        node.findings.append(Finding("LOW", "Script/launcher files inside the archive", _names(scripts),
                                     "SCRIPT_FILES", scripts[:10]))
    if skipped:
        node.findings.append(Finding("LOW", "Entries that could not be scanned", _names(skipped, 4), "SKIPPED"))
    node.info.append(
        f"Contents: {counts['files']} files - {counts['classes']} classes, {counts['pe']} EXE/DLL, "
        f"{counts['archives']} nested archives, {counts['other']} other, {counts['media']} media (skipped)")


# ---------------------------------------------------------------------------
# Top-level entry points
# ---------------------------------------------------------------------------
def scan_file(path, progress=None):
    ctx = Ctx(progress)
    node = ScanNode(path, "FILE", 0)
    try:
        node.size = os.path.getsize(path)
        with open(path, "rb") as fh:
            head = fh.read(8)
        node.sha256 = sha256_file(path)
    except OSError as e:
        node.error = f"cannot read file: {e}"
        return node
    try:
        ctx.say(f"Scanning {os.path.basename(path)}")
        if head[:4] in (b"PK\x03\x04", b"PK\x05\x06") or (head[:2] != b"MZ" and zipfile.is_zipfile(path)):
            try:
                with zipfile.ZipFile(path) as zf:
                    scan_zip(zf, node, 0, ctx)
            except zipfile.BadZipFile as e:
                node.error = f"corrupt archive: {e}"
                if node.size <= MAX_FILE_BYTES:
                    with open(path, "rb") as fh:
                        fill_generic(node, fh.read(), path)
        elif node.size > MAX_FILE_BYTES:
            node.error = f"file larger than {MAX_FILE_BYTES // MB} MB - skipped"
        else:
            with open(path, "rb") as fh:
                data = fh.read()
            fill_node(node, data, 0, ctx, path)
    except Exception as e:
        node.error = f"internal scanner error: {type(e).__name__}: {e}"
    return node


def collect_paths(paths, limit=5000):
    out, seen = [], set()

    def add(p):
        k = os.path.normcase(os.path.abspath(p))
        if k not in seen and len(out) < limit:
            seen.add(k)
            out.append(p)

    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for fn in sorted(files):
                    if os.path.splitext(fn)[1].lower() in SCAN_EXTS:
                        add(os.path.join(root, fn))
        elif os.path.isfile(p):
            add(p)
    return out


# ---------------------------------------------------------------------------
# Report rendering (list of (tag, text) so the GUI can colour it; CLI prints plain)
# ---------------------------------------------------------------------------
def _vtag(v):
    return {V_CLEAN: "v_clean", V_SUSP: "v_susp", V_THREAT: "v_threat"}[v]


def _render_findings(node, out, indent):
    pad = " " * indent
    fs = sort_findings(node.findings)
    for f in fs[:MAX_FINDINGS]:
        rule = f"  ({f.rule})" if f.rule else ""
        out.append((f.sev, f"{pad}[{f.sev}] {f.title}"))
        out.append(("dim", rule + "\n"))
        if f.detail:
            out.append(("plain", f"{pad}    {f.detail}\n"))
        if f.where:
            more = f" (+{len(f.where) - 3} more)" if len(f.where) > 3 else ""
            out.append(("dim", f"{pad}    in: {', '.join(f.where[:3])}{more}\n"))
    if len(fs) > MAX_FINDINGS:
        out.append(("dim", f"{pad}... {len(fs) - MAX_FINDINGS} more findings not shown\n"))


def _render_children(node, out, indent):
    pad = " " * indent
    clean = []
    for c in node.children:
        v = c.verdict
        interesting = v != V_CLEAN or c.error or any(f.sev not in ("INFO",) for f in c.findings)
        if not interesting:
            clean.append(c)
            continue
        out.append(("hdr", f"{pad}>> inside: {c.name}\n"))
        out.append(("plain", f"{pad}   {c.kind}, {c.size} bytes -> "))
        out.append((_vtag(v), f"{v} (score {c.score})\n"))
        if c.sha256:
            out.append(("dim", f"{pad}   sha256 {c.sha256}\n"))
        for line in c.info:
            out.append(("plain", f"{pad}   {line}\n"))
        if c.error:
            out.append(("MEDIUM", f"{pad}   ERROR: {c.error}\n"))
        _render_findings(c, out, indent + 3)
        _render_children(c, out, indent + 3)
        out.append(("plain", "\n"))
    if clean:
        if len(clean) <= 12:
            for c in clean:
                out.append(("v_clean", f"{pad}[ok] "))
                out.append(("plain", f"{c.name}  ({c.kind}, {c.size} bytes)  contents clean\n"))
        else:
            names = ", ".join(os.path.basename(c.name) for c in clean[:6])
            out.append(("v_clean", f"{pad}[ok] "))
            out.append(("plain", f"{len(clean)} embedded files scanned clean: {names}, ...\n"))


def render(node):
    out = []
    bar, thin = "=" * 72, "-" * 72
    out.append(("dim", bar + "\n"))
    out.append(("hdr", f"FILE: {node.name}\n"))
    out.append(("plain", f"TYPE: {node.kind}   SIZE: {node.size} bytes\n"))
    if node.sha256:
        out.append(("dim", f"SHA256: {node.sha256}\n"))
    for line in node.info:
        out.append(("plain", f"    {line}\n"))
    v = node.verdict
    out.append((_vtag(v), f"VERDICT: {v}   (risk score {node.score})\n"))
    out.append(("dim", thin + "\n"))
    if node.error:
        out.append(("MEDIUM", f"ERROR: {node.error}\n"))
    if not node.findings and not node.children and not node.error:
        out.append(("plain", "No threat indicators found.\n"))
    _render_findings(node, out, 0)
    _render_children(node, out, 0)
    out.append(("dim", bar + "\n"))
    return out


def render_text(node):
    return "".join(t for _, t in render(node))


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
class AzulsApp:
    BG = "#0f172a"

    def __init__(self, root, dnd=False):
        self.root = root
        self.dnd = dnd
        self.files = []
        self.nodes = []
        self.q = queue.Queue()      # worker thread -> UI thread (Tk is NOT thread safe)
        self.scanning = False
        self._closing = False
        self._pump_id = None
        self.root.title("Azuls Checker - Static JAR/ZIP/DLL/EXE Scanner")
        self.root.geometry("1050x720")
        self.root.configure(bg=self.BG)
        self._build_ui()
        self._set_status("Ready - drop files/folders here, or click Browse.")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._pump_id = self.root.after(50, self._pump)

    def _on_close(self):
        self._closing = True
        try:
            if self._pump_id is not None:
                self.root.after_cancel(self._pump_id)
        except Exception:
            pass
        self.root.destroy()

    # -- thread-safe UI plumbing -------------------------------------------------------------
    def _post(self, fn, *args):
        self.q.put((fn, args))

    def _pump(self):
        try:
            while True:
                fn, args = self.q.get_nowait()
                try:
                    fn(*args)
                except Exception as e:  # a broken callback must never kill the UI loop
                    print("UI callback error:", e, file=sys.stderr)
        except queue.Empty:
            pass
        if not self._closing:
            self._pump_id = self.root.after(50, self._pump)

    def _set_status(self, msg):
        self.status_var.set(msg)

    # -- UI ----------------------------------------------------------------------------------
    def _build_ui(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("Azul.Horizontal.TProgressbar", troughcolor="#1e293b", background="#38bdf8")

        header = tk.Frame(self.root, bg=self.BG)
        header.pack(fill="x", padx=16, pady=(14, 6))
        tk.Label(header, text="Azuls Checker", font=("Segoe UI", 20, "bold"),
                 fg="#38bdf8", bg=self.BG).pack(side="left")
        tk.Label(header, text="  Static analysis only - never executes the file",
                 font=("Segoe UI", 10), fg="#94a3b8", bg=self.BG).pack(side="left", padx=8)

        self.drop = tk.Frame(self.root, bg="#1e293b", highlightbackground="#38bdf8", highlightthickness=2, bd=0)
        self.drop.pack(fill="x", padx=16, pady=8)
        hint = ("\U0001F4C2 Drag & drop .jar / .zip / .dll / .exe files or folders here\n(or click to browse)"
                if self.dnd else
                "\U0001F4C2 Click here to select .jar / .zip / .dll / .exe files\n"
                "(drag & drop is off - run:  pip install tkinterdnd2  and restart)")
        self.drop_label = tk.Label(self.drop, text=hint, font=("Segoe UI", 13), fg="#cbd5e1",
                                   bg="#1e293b", cursor="hand2", justify="center")
        self.drop_label.pack(pady=22)
        for w in (self.drop, self.drop_label):
            w.bind("<Button-1>", lambda e: self.browse_files())
        self.drop.bind("<Enter>", lambda e: self.drop.configure(bg="#2d3a59"))
        self.drop.bind("<Leave>", lambda e: self.drop.configure(bg="#1e293b"))

        btns = tk.Frame(self.root, bg=self.BG)
        btns.pack(fill="x", padx=16, pady=(0, 8))
        self.btn_browse = self._btn(btns, "Browse files", self.browse_files, "#38bdf8", "#7dd3fc", bold=True)
        self.btn_folder = self._btn(btns, "Add folder", self.browse_folder, "#38bdf8", "#7dd3fc", bold=True)
        self.btn_scan = self._btn(btns, "Scan selected", self.start_scan, "#22d3ee", "#67e8f9", bold=True)
        self.btn_clear = self._btn(btns, "Clear", self.clear_all, "#334155", "#475569", fg="#e2e8f0")
        self.btn_save = self._btn(btns, "Save report", self.save_report, "#334155", "#475569", fg="#e2e8f0")
        self.count_var = tk.StringVar(value="0 files selected")
        tk.Label(btns, textvariable=self.count_var, font=("Segoe UI", 10), fg="#94a3b8",
                 bg=self.BG).pack(side="right")

        lf = tk.Frame(self.root, bg=self.BG)
        lf.pack(fill="x", padx=16, pady=(0, 8))
        tk.Label(lf, text="Selected files", font=("Segoe UI", 11, "bold"), fg="#cbd5e1", bg=self.BG).pack(anchor="w")
        self.file_list = tk.Listbox(lf, bg="#0b1120", fg="#cbd5e1", selectbackground="#38bdf8",
                                    selectforeground="#0f172a", activestyle="none", borderwidth=0,
                                    highlightthickness=1, highlightcolor="#38bdf8",
                                    font=("Consolas", 10), height=5)
        self.file_list.pack(fill="x", pady=(4, 0))

        rf = tk.Frame(self.root, bg=self.BG)
        rf.pack(fill="both", expand=True, padx=16, pady=(0, 6))
        tk.Label(rf, text="Scan results", font=("Segoe UI", 11, "bold"), fg="#cbd5e1", bg=self.BG).pack(anchor="w")
        box = tk.Frame(rf, bg=self.BG)
        box.pack(fill="both", expand=True, pady=(4, 0))
        sb = tk.Scrollbar(box)
        sb.pack(side="right", fill="y")
        self.result_text = tk.Text(box, bg="#0b1120", fg="#cbd5e1", borderwidth=0, highlightthickness=1,
                                   highlightcolor="#38bdf8", font=("Consolas", 10), wrap="word",
                                   yscrollcommand=sb.set)
        self.result_text.pack(side="left", fill="both", expand=True)
        sb.config(command=self.result_text.yview)
        for tag, color, bold in (("CRITICAL", "#f87171", True), ("HIGH", "#fb923c", True),
                                 ("MEDIUM", "#facc15", False), ("LOW", "#94a3b8", False),
                                 ("INFO", "#64748b", False), ("dim", "#64748b", False),
                                 ("hdr", "#e2e8f0", True), ("plain", "#cbd5e1", False),
                                 ("v_clean", "#4ade80", True), ("v_susp", "#fb923c", True),
                                 ("v_threat", "#f87171", True)):
            self.result_text.tag_configure(tag, foreground=color,
                                           font=("Consolas", 10, "bold") if bold else ("Consolas", 10))
        self.result_text.configure(state="disabled")

        bar = tk.Frame(self.root, bg=self.BG)
        bar.pack(fill="x", padx=16, pady=(0, 10))
        self.status_var = tk.StringVar()
        tk.Label(bar, textvariable=self.status_var, anchor="w", font=("Segoe UI", 9), fg="#64748b",
                 bg=self.BG).pack(side="left", fill="x", expand=True)
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=140,
                                        style="Azul.Horizontal.TProgressbar")
        self.progress.pack(side="right")

        self._setup_dnd([self.root, self.drop, self.drop_label, self.file_list, self.result_text])

    def _btn(self, parent, text, cmd, bg, active, fg="#0f172a", bold=False):
        b = tk.Button(parent, text=text, command=cmd, bg=bg, fg=fg, activebackground=active,
                      activeforeground=fg, relief="flat", padx=14,
                      font=("Segoe UI", 10, "bold" if bold else "normal"))
        b.pack(side="left", padx=4)
        return b

    def _setup_dnd(self, widgets):
        if not self.dnd:
            return
        for w in widgets:
            try:
                w.drop_target_register(DND_FILES)
                w.dnd_bind("<<Drop>>", self._on_drop)
            except Exception as e:
                print(f"drag&drop registration failed for {w}: {e}", file=sys.stderr)

    def _on_drop(self, event):
        try:
            # event.data is a Tcl list: paths with spaces arrive as {C:/My Files/a.jar}.
            # splitlist parses that correctly; str.split() does not.
            self.add_paths(list(self.root.tk.splitlist(event.data)))
        except Exception as e:
            self._set_status(f"Drop failed: {e}")
        return "copy"

    # -- actions -----------------------------------------------------------------------------
    def browse_files(self):
        paths = filedialog.askopenfilenames(
            title="Select JAR / ZIP / DLL / EXE to scan",
            filetypes=[("Executables / archives", "*.jar *.zip *.dll *.exe *.scr *.sys *.ocx *.class *.war"),
                       ("JAR", "*.jar"), ("ZIP", "*.zip"), ("DLL", "*.dll"), ("EXE", "*.exe"),
                       ("All files", "*.*")])
        if paths:
            self.add_paths(list(paths))

    def browse_folder(self):
        d = filedialog.askdirectory(title="Select a folder to scan (recursive)")
        if d:
            self.add_paths([d])

    def add_paths(self, paths):
        known = {os.path.normcase(os.path.abspath(p)) for p in self.files}
        added = 0
        for p in collect_paths(paths):
            k = os.path.normcase(os.path.abspath(p))
            if k not in known:
                known.add(k)
                self.files.append(p)
                added += 1
        self.file_list.delete(0, "end")
        for p in self.files:
            self.file_list.insert("end", p)
        self.count_var.set(f"{len(self.files)} files selected")
        if added:
            self._set_status(f"{added} file(s) added - click Scan selected.")
        else:
            self._set_status("Nothing new to add (no supported files found).")

    def clear_all(self):
        if self.scanning:
            return
        self.files, self.nodes = [], []
        self.file_list.delete(0, "end")
        self.count_var.set("0 files selected")
        self._write_results(None)
        self._set_status("Cleared.")

    def _write_results(self, node):
        self.result_text.configure(state="normal")
        if node is None:
            self.result_text.delete("1.0", "end")
        else:
            start = self.result_text.index("end-1c")
            for tag, text in render(node):
                self.result_text.insert("end", text, tag)
            self.result_text.yview(start)
        self.result_text.configure(state="disabled")

    def start_scan(self):
        if self.scanning:
            return
        if not self.files:
            messagebox.showinfo("Azuls Checker", "No files selected. Drop files here or click Browse.")
            return
        self.nodes = []
        self._write_results(None)
        self.scanning = True
        for b in (self.btn_scan, self.btn_clear, self.btn_browse, self.btn_folder):
            b.configure(state="disabled")
        self.progress.start(12)
        threading.Thread(target=self._worker, args=(list(self.files),), daemon=True).start()

    # -- worker thread: NO Tk calls in here, only self._post(...) ------------------------------
    def _worker(self, files):
        total = len(files)
        try:
            for i, path in enumerate(files, 1):
                prefix = f"[{i}/{total}] "
                self._post(self._set_status, f"{prefix}Scanning {os.path.basename(path)}")
                try:
                    node = scan_file(path, progress=lambda m, p=prefix: self._post(self._set_status, p + m))
                except Exception as e:
                    node = ScanNode(path)
                    node.error = f"internal scanner error: {type(e).__name__}: {e}"
                self._post(self._got_result, node)
        finally:
            self._post(self._scan_done, total)

    def _got_result(self, node):
        self.nodes.append(node)
        self._write_results(node)

    def _scan_done(self, total):
        self.scanning = False
        self.progress.stop()
        for b in (self.btn_scan, self.btn_clear, self.btn_browse, self.btn_folder):
            b.configure(state="normal")
        threats = sum(1 for n in self.nodes if n.verdict == V_THREAT)
        susp = sum(1 for n in self.nodes if n.verdict == V_SUSP)
        self._set_status(f"Scan complete - {total} file(s): {threats} threat(s), {susp} suspicious.")
        try:
            self.root.bell()
        except Exception:
            pass

    def save_report(self):
        if not self.nodes:
            messagebox.showinfo("Azuls Checker", "Nothing to save yet - run a scan first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt",
                                            filetypes=[("Text report", "*.txt"), ("JSON", "*.json")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                if path.lower().endswith(".json"):
                    json.dump([n.to_dict() for n in self.nodes], fh, indent=2)
                else:
                    fh.write("\n".join(render_text(n) for n in self.nodes))
            self._set_status(f"Report saved to {path}")
        except OSError as e:
            messagebox.showerror("Azuls Checker", f"Could not save report:\n{e}")


def run_gui(paths=()):
    if tk is None:
        print("tkinter is not available in this Python. Use the command line instead:\n"
              "    python azuls_checker.py FILE [FILE ...]", file=sys.stderr)
        return 3
    root, dnd = None, False
    if DND_IMPORT_OK:
        try:
            root = TkinterDnD.Tk()
            dnd = True
        except Exception as e:
            print(f"tkdnd could not be loaded ({e}); drag & drop disabled.", file=sys.stderr)
            try:  # TkinterDnD.Tk() leaves a half-built root behind when it fails
                if getattr(tk, "_default_root", None) is not None:
                    tk._default_root.destroy()
            except Exception:
                pass
            root = None
    if root is None:
        root = tk.Tk()
    app = AzulsApp(root, dnd)
    if paths:
        app.add_paths(list(paths))
    root.mainloop()
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def run_cli(args):
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass
    files = collect_paths(args.paths)
    if not files:
        print("azuls_checker: no scannable files found.", file=sys.stderr)
        return 3
    nodes = [scan_file(p) for p in files]
    if args.json:
        print(json.dumps([n.to_dict() for n in nodes], indent=2))
    else:
        for n in nodes:
            print(render_text(n))
        counts = collections.Counter(n.verdict for n in nodes)
        print(f"Summary: {len(nodes)} file(s) - {counts[V_THREAT]} threat, "
              f"{counts[V_SUSP]} suspicious, {counts[V_CLEAN]} clean")
    if all(n.error and not n.findings and not n.children for n in nodes):
        return 3
    if any(n.verdict == V_THREAT for n in nodes):
        return 2
    if args.fail_on == "suspicious" and any(n.verdict == V_SUSP for n in nodes):
        return 1
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Azuls Checker - static JAR/ZIP/DLL/EXE scanner (never executes files)")
    ap.add_argument("paths", nargs="*", help="files or folders to scan (omit to open the GUI)")
    ap.add_argument("--gui", action="store_true", help="open the GUI with the given paths preloaded")
    ap.add_argument("--headless", "--cli", dest="headless", action="store_true", help="force command-line mode")
    ap.add_argument("--json", action="store_true", help="JSON output (CLI)")
    ap.add_argument("--fail-on", choices=["threat", "suspicious"], default="threat",
                    help="CLI exit code policy (default: threat)")
    ap.add_argument("--version", action="version", version=f"Azuls Checker {VERSION}")
    args = ap.parse_args(argv)
    if args.headless or (args.paths and not args.gui):
        return run_cli(args)
    return run_gui(args.paths)


if __name__ == "__main__":
    sys.exit(main())
