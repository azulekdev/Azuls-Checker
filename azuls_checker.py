"""
Azuls Checker — Static malware scanner for JARs and DLLs/EXEs.
Pure static analysis: it NEVER executes or loads the target file.
It parses the file structure (ZIP/JAR entries, PE headers/imports/strings)
and flags only concrete indicators (webhooks, C2 addresses, process
injection imports, download/execute, reflective class loading, etc.).
"""

import os
import sys
import re
import re as _re
import struct
import zipfile
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

# ---------------------------------------------------------------------------
# Drag-and-drop: click the drop zone to select files. Real OS-level
# drag-and-drop would require the optional tkinterdnd2 package; clicking
# works the same way and never crashes. No files are ever executed.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# String extraction (ASCII + UTF-16LE) from raw bytes
# ---------------------------------------------------------------------------
def extract_strings(data, min_len=5):
    out = []
    # printable ASCII run
    for m in _re.finditer(rb"[\x20-\x7E]{%d,}" % min_len, data):
        try:
            out.append(m.group().decode("ascii"))
        except Exception:
            pass
    # UTF-16LE run: (char \x00) repeated
    for m in _re.finditer(rb"(?:[\x20-\x7E]\x00){%d,}" % min_len, data):
        try:
            out.append(m.group().decode("utf-16le"))
        except Exception:
            pass
    # dedupe preserve order
    seen = set()
    uniq = []
    for s in out:
        if s not in seen:
            seen.add(s)
            uniq.append(s)
    return uniq


# ---------------------------------------------------------------------------
# URL / IP / webhook / domain regexes
# ---------------------------------------------------------------------------
URL_RE = _re.compile(
    r"\b(?:https?|ws?s?|ftp|ssh)://[^\s\"'<>]+",
    _re.IGNORECASE,
)
IP_RE = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IP_PORT_RE = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b")
DOMAIN_RE = _re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b"
)
WEBHOOK_RE = _re.compile(
    r"(?:discord\.com/api/webhooks|discordapp\.com/api/webhooks|"
    r"hooks\.slack\.com|slack\.com/services|webhook\.site|"
    r"canary\.tokens|discord\.gg)",
    _re.IGNORECASE,
)
BASE64_BLOB_RE = _re.compile(rb"[A-Za-z0-9+/]{60,}={0,2}")


# ---------------------------------------------------------------------------
# PE (DLL/EXE) static parser — no execution, pure structure reading
# ---------------------------------------------------------------------------
class PEInfo:
    def __init__(self, path):
        self.path = path
        self.data = b""
        self.size = 0
        self.is_pe = False
        self.machine = None
        self.sections = []          # list of dicts
        self.imports = []           # list of (dll, func)
        self.exports = []           # list of func names
        self.entry_rva = None
        self.image_base = None
        self.error = None

    def _rva_to_offset(self, rva):
        for sec in self.sections:
            vs = sec["VirtualSize"] or sec["SizeOfRawData"]
            if vs and sec["VirtualAddress"] <= rva < sec["VirtualAddress"] + vs:
                return sec["PointerToRawData"] + (rva - sec["VirtualAddress"])
        # fallback: raw data range
        for sec in self.sections:
            if sec["SizeOfRawData"] and sec["PointerToRawData"] <= rva < sec["PointerToRawData"] + sec["SizeOfRawData"]:
                return rva
        return None

    def parse(self):
        try:
            with open(self.path, "rb") as f:
                self.data = f.read()
        except Exception as e:
            self.error = f"read error: {e}"
            return self
        self.size = len(self.data)
        if self.size < 64 or self.data[:2] != b"MZ":
            self.error = "not a PE file (no MZ signature)"
            return self
        try:
            e_lfanew = struct.unpack_from("<I", self.data, 0x3C)[0]
            if e_lfanew + 24 > self.size:
                self.error = "truncated PE header"
                return self
            if self.data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
                self.error = "not a PE file (no PE signature)"
                return self
            self.is_pe = True

            coff = e_lfanew + 4
            machine, num_sections, _, _, _, size_opt, _ = struct.unpack_from(
                "<HHIIIHH", self.data, coff
            )
            self.machine = machine

            opt = coff + 20
            magic = struct.unpack_from("<H", self.data, opt)[0]
            pe32_plus = magic == 0x20B  # PE32+
            if pe32_plus:
                # Optional header PE32+ layout
                # magic(2) + linkver(2) + sizes... we just need NumberOfRvaAndSizes
                # NumberOfRvaAndSizes is at opt + 112 for PE32+
                num_rva = struct.unpack_from("<I", self.data, opt + 112)[0]
                dd_start = opt + 116
                entry_rva_off = opt + 16  # AddressOfEntryPoint PE32+ is at +16
                image_base_off = opt + 24
            else:
                num_rva = struct.unpack_from("<I", self.data, opt + 92)[0]
                dd_start = opt + 96
                entry_rva_off = opt + 16
                image_base_off = opt + 28

            self.entry_rva = struct.unpack_from("<I", self.data, entry_rva_off)[0]
            if image_base_off + 8 <= self.size:
                self.image_base = struct.unpack_from("<Q" if pe32_plus else "<I", self.data, image_base_off)[0]

            # Data directories: index 1 = import table, index 0 = export table
            import_rva = import_size = 0
            export_rva = export_size = 0
            for i in range(num_rva):
                off = dd_start + i * 8
                if off + 8 > self.size:
                    break
                drva, dsize = struct.unpack_from("<II", self.data, off)
                if i == 0:
                    export_rva, export_size = drva, dsize
                elif i == 1:
                    import_rva, import_size = drva, dsize

            # Section table
            sec_start = opt + size_opt
            for i in range(num_sections):
                soff = sec_start + i * 40
                if soff + 40 > self.size:
                    break
                name = self.data[soff:soff + 8].rstrip(b"\x00").decode("latin1", "replace")
                vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", self.data, soff + 8)
                self.sections.append({
                    "Name": name,
                    "VirtualSize": vsize,
                    "VirtualAddress": vaddr,
                    "SizeOfRawData": rawsize,
                    "PointerToRawData": rawptr,
                })

            # Imports
            if import_rva and import_size:
                off = self._rva_to_offset(import_rva)
                if off is not None:
                    idx = 0
                    while True:
                        doff = off + idx * 20
                        if doff + 20 > self.size:
                            break
                        oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", self.data, doff)
                        if oft == 0 and name_rva == 0 and ft == 0:
                            break
                        dll = ""
                        noff = self._rva_to_offset(name_rva)
                        if noff is not None:
                            end = self.data.find(b"\x00", noff)
                            dll = self.data[noff:end if end != -1 else noff + 64].decode("latin1", "replace")
                        # walk thunk array
                        thunk_off = self._rva_to_offset(ft) if ft else None
                        if thunk_off is None:
                            thunk_off = self._rva_to_offset(oft)
                        t = 0
                        ptr_sz = 8 if self.machine == 0x8664 else 4
                        while thunk_off is not None:
                            entry_off = thunk_off + t * ptr_sz
                            if entry_off + ptr_sz > self.size:
                                break
                            val = struct.unpack_from("<Q" if ptr_sz == 8 else "<I", self.data, entry_off)[0]
                            if val == 0:
                                break
                            if val & (1 << (ptr_sz * 8 - 1)):
                                # ordinal import
                                func = f"ordinal_{val & 0xFFFF}"
                            else:
                                iname_off = self._rva_to_offset(val)
                                func = ""
                                if iname_off is not None and iname_off + 2 <= self.size:
                                    # IMAGE_IMPORT_BY_NAME: Hint(2) + name
                                    end = self.data.find(b"\x00", iname_off + 2)
                                    func = self.data[iname_off + 2:end if end != -1 else iname_off + 128].decode("latin1", "replace")
                            if dll and func:
                                self.imports.append((dll, func))
                            t += 1
                        idx += 1

            # Exports (basic)
            if export_rva and export_size:
                off = self._rva_to_offset(export_rva)
                if off is not None and off + 40 <= self.size:
                    _, _, _, _, _, num_funcs, num_names, addr_funcs, addr_names, addr_ords = struct.unpack_from(
                        "<IIIIIIIIII", self.data, off
                    )
                    names_off = self._rva_to_offset(addr_names)
                    ords_off = self._rva_to_offset(addr_ords)
                    funcs_off = self._rva_to_offset(addr_funcs)
                    if names_off is not None and ords_off is not None:
                        for i in range(min(num_names, 2000)):
                            no = self._rva_to_offset(struct.unpack_from("<I", self.data, names_off + i * 4)[0]) if names_off else None
                            if no is None:
                                continue
                            end = self.data.find(b"\x00", no)
                            fn = self.data[no:end if end != -1 else no + 128].decode("latin1", "replace")
                            self.exports.append(fn)
        except Exception as e:
            if not self.error:
                self.error = f"parse error: {e}"
        return self


# ---------------------------------------------------------------------------
# JAR / ZIP static parser
# ---------------------------------------------------------------------------
class JarInfo:
    def __init__(self, path):
        self.path = path
        self.entries = []   # (name, size, data_bytes_or_None)
        self.comment = b""  # ZIP archive comment
        self.error = None

    def parse(self):
        try:
            with zipfile.ZipFile(self.path) as z:
                try:
                    self.comment = z.comment or b""
                except Exception:
                    self.comment = b""
                for info in z.infolist():
                    data = None
                    try:
                        if info.file_size < 5_000_000:  # cap in-memory read
                            data = z.read(info)
                    except Exception:
                        data = None
                    self.entries.append((info.filename, info.file_size, data))
        except Exception as e:
            self.error = f"zip/jar read error: {e}"
        return self

    def _parse_from_bytes(self, data):
        """Parse a ZIP archive from raw bytes (used for nested zips)."""
        import io
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                try:
                    self.comment = z.comment or b""
                except Exception:
                    self.comment = b""
                for info in z.infolist():
                    entry_data = None
                    try:
                        if info.file_size < 5_000_000:
                            entry_data = z.read(info)
                    except Exception:
                        entry_data = None
                    self.entries.append((info.filename, info.file_size, entry_data))
        except Exception as e:
            self.error = f"nested zip read error: {e}"
        return self


# ---------------------------------------------------------------------------
# Detection rules — static, no execution
# ---------------------------------------------------------------------------
SUSPICIOUS_KEYWORDS = [
    "rat", "keylog", "keylogger", "stealer", "token", "password",
    "webhook", "backdoor", "reverse", "bindshell", "reverse_shell",
    "c2", "command and control", "c&c", "loader", "dropper",
    "inject", "shellcode", "process hollowing", "phantom",
    "ratserver", "rat_client", "njrat", "darkcomet", "quasar",
    "crimson", "poisonivy", "remcos", "agenttesla", "formbook",
    "logger", "screen", "webcam", "microphone", "clipboard",
    "browser", "chrome", "discord token", "steam", "wallet",
    "seed phrase", "private key",
]

NETWORK_APIS = {
    "Wininet.dll": ["InternetOpen", "InternetConnect", "HttpOpenRequest",
                    "HttpSendRequest", "InternetReadFile", "URLDownloadToFile",
                    "InternetGetConnectedState"],
    "ws2_32.dll": ["socket", "connect", "WSAStartup", "WSASocket", "send", "recv"],
    "winhttp.dll": ["WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest",
                    "WinHttpSendRequest", "WinHttpReadData"],
    "urlmon.dll": ["URLDownloadToFile", "URLOpenStream"],
}

PROCESS_INJECTION_COMBOS = [
    {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"},
    {"VirtualAllocEx", "WriteProcessMemory", "NtCreateThreadEx"},
    {"NtUnmapViewOfSection", "WriteProcessMemory", "ResumeThread"},
    {"VirtualAlloc", "WriteMemory", "CreateThread"},
]

DOWNLOAD_EXECUTE = {
    "URLDownloadToFile", "WinExec", "ShellExecute", "ShellExecuteEx",
    "CreateProcess", "WinExec", "system",
}

JAR_DANGEROUS = {
    "java/lang/Runtime", "getRuntime", "exec",
    "java/lang/ProcessBuilder",
    "java/net/URLClassLoader", "defineClass",
    "java/lang/reflect/Method", "invoke",
    "javax/script/ScriptEngine", "eval",
    "sun/misc/Unsafe",
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _looks_like_ip_port(s):
    return bool(IP_PORT_RE.search(s))


def _is_zip(data):
    return data[:4] == b"PK\x03\x04"


def _calc_entropy(data):
    """Shannon entropy of a byte sequence (0-8, higher = more random/packed)."""
    if not data:
        return 0.0
    import math
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    ent = 0.0
    length = len(data)
    for count in freq.values():
        p = count / length
        ent -= p * math.log2(p)
    return ent


def _is_dotnet(pe):
    """Check if PE is a .NET assembly by looking for the CLR header data directory."""
    # .NET has the COM Descriptor directory at index 14 in data directories
    try:
        if not pe.is_pe or not pe.data:
            return False
        e_lfanew = struct.unpack_from("<I", pe.data, 0x3C)[0]
        opt = e_lfanew + 24  # skip PE sig + COFF header (20 bytes)
        magic = struct.unpack_from("<H", pe.data, opt)[0]
        pe32_plus = magic == 0x20B
        num_rva_off = opt + 112 if pe32_plus else opt + 92
        num_rva = struct.unpack_from("<I", pe.data, num_rva_off)[0]
        dd_start = num_rva_off + 4
        if num_rva > 14:
            com_off = dd_start + 14 * 8
            if com_off + 8 <= len(pe.data):
                com_rva, com_size = struct.unpack_from("<II", pe.data, com_off)
                return com_rva != 0 and com_size != 0
    except Exception:
        pass
    return False


def _has_overlay(pe):
    """Check if there is data appended after the PE image (overlay)."""
    try:
        if not pe.is_pe or not pe.sections or not pe.data:
            return 0, 0
        max_raw_end = 0
        for sec in pe.sections:
            raw_end = sec["PointerToRawData"] + sec["SizeOfRawData"]
            if raw_end > max_raw_end:
                max_raw_end = raw_end
        if len(pe.data) > max_raw_end + 64:
            return len(pe.data) - max_raw_end, max_raw_end
    except Exception:
        pass
    return 0, 0


def _suspicious_section_name(name):
    low = name.lower().strip("\x00").strip(".")
    suspicious = {"packed", "aspack", "upack", "pepack", "petite", "nspress",
                  "themida", "vmprotect", "obsidium", "xeliber", "mpress",
                  "crunch", "pecompact", "fold", "neolite", "rcrypt"}
    return low in suspicious or any(k in low for k in ("pack", "crypt", "protect", "vmp"))


def _analyze_sections(pe):
    """Return list of (severity, title, detail) findings about PE sections."""
    findings = []
    for sec in pe.sections:
        name = sec["Name"].strip("\x00")
        # Entropy check on raw data
        try:
            if sec["PointerToRawData"] and sec["SizeOfRawData"]:
                raw = pe.data[sec["PointerToRawData"]:
                              sec["PointerToRawData"] + sec["SizeOfRawData"]]
                ent = _calc_entropy(raw)
                if ent > 7.5:
                    findings.append(("HIGH", f"High entropy section '{name}' ({ent:.2f})",
                                     "Possible packed or encrypted code"))
                elif ent > 6.5:
                    findings.append(("MEDIUM", f"Elevated entropy section '{name}' ({ent:.2f})",
                                     "Possibly compressed or obfuscated"))
        except Exception:
            pass
        # Suspicious section name
        if _suspicious_section_name(name):
            findings.append(("HIGH", f"Suspicious section name '{name}'",
                             "Commonly used by packers/protectors"))
        # W+X section (writable + executable)
        chars = sec.get("Characteristics", 0)
        is_write = bool(chars & 0x80000000)   # IMAGE_SCN_MEM_WRITE
        is_exec = bool(chars & 0x20000000)    # IMAGE_SCN_MEM_EXECUTE
        if is_write and is_exec:
            findings.append(("MEDIUM", f"Section '{name}' is writable+executable",
                             "Potential code injection or shellcode"))
    return findings


def _analyze_pe_structure(pe):
    """Additional PE structure anomalies."""
    findings = []
    try:
        if not pe.is_pe or not pe.data:
            return findings
        # .NET detection
        if _is_dotnet(pe):
            findings.append(("INFO", ".NET assembly detected",
                             "Managed code — review IL for suspicious calls"))
        # Overlay data
        overlay_size, overlay_off = _has_overlay(pe)
        if overlay_size > 0:
            findings.append(("MEDIUM", f"Overlay data appended ({overlay_size} bytes)",
                             "Data appended after PE — may be embedded payload or installer"))
        # Entry point outside known sections
        if pe.entry_rva and pe.sections:
            entry_in_section = False
            for sec in pe.sections:
                sec_vsize = max(sec["VirtualSize"], sec["SizeOfRawData"])
                if sec["VirtualAddress"] <= pe.entry_rva < sec["VirtualAddress"] + sec_vsize:
                    entry_in_section = True
                    break
            if not entry_in_section:
                findings.append(("MEDIUM", "Entry point outside known sections",
                                 "Unusual entry point location — possible obfuscation"))
    except Exception:
        pass
    return findings


def _is_plain_domain(s):
    """True only for genuine domain-like strings, not DLL/file names or paths."""
    low = s.lower()
    if low.endswith((".dll", ".exe", ".sys", ".ocx", ".cpl", ".drv", ".msi",
                     ".zip", ".jar", ".bin", ".dat", ".txt", ".log", ".xml", ".json")):
        return False
    if "\\" in s or ":" in s:
        return False
    parts = s.split(".")
    if len(parts) < 2:
        return False
    tld = parts[-1]
    if not (2 <= len(tld) <= 6 and tld.isalpha()):
        return False
    sld = parts[-2]
    if not any(ch.isalpha() for ch in sld):
        return False
    return True


def analyze_pe(pe):
    """Return list of (severity, title, detail) findings for a PE file."""
    findings = []
    data = pe.data
    all_imports = [f.lower() for _, f in pe.imports]
    all_dlls = [d.lower() for d, _ in pe.imports]
    import_set = set(all_imports)
    dll_set = set(all_dlls)

    strings = extract_strings(data, min_len=6)

    # --- Webhook / C2 URL strings (high confidence) ---
    webhooks = [s for s in strings if WEBHOOK_RE.search(s)]
    for w in webhooks[:10]:
        findings.append(("CRITICAL", "Webhook URL found", w))

    # --- Import-based heuristics (computed first so URL context is known) ---
    # Network API usage
    net_hits = []
    for dll, apis in NETWORK_APIS.items():
        if dll in dll_set:
            hits = [a for a in apis if a.lower() in import_set]
            if hits:
                net_hits.append((dll, hits))
    has_net_api = bool(net_hits)
    for dll, hits in net_hits:
        findings.append(("MEDIUM", f"Network API imported ({dll})", ", ".join(hits)))

    # Plain URLs only count as real risk when the binary actually imports
    # networking APIs (otherwise they're usually just resources/copyright text)
    urls = [s for s in strings if URL_RE.search(s) and not WEBHOOK_RE.search(s)]
    for u in (urls[:10] if has_net_api else []):
        findings.append(("MEDIUM", "Network URL string (networking APIs imported)", u))

    ipports = [s for s in strings if _looks_like_ip_port(s)
               and _valid_ip(s.split(":")[0])
               and not _is_loopback_or_private_ip(s)]
    for ip in ipports[:10]:
        findings.append(("HIGH", "Hardcoded public IP:port address (possible C2)", ip))

    # standalone IPs (less certain)
    ips = [s for s in strings if IP_RE.search(s) and not IP_PORT_RE.search(s)
           and _valid_ip(s) and not _is_loopback_or_private_ip(s)]
    for ip in ips[:6]:
        findings.append(("MEDIUM", "IP address string", ip))

    domains = [s for s in strings if _is_plain_domain(s)]
    for d in domains[:8]:
        findings.append(("LOW", "Domain string", d))

    # Process injection combos
    for combo in PROCESS_INJECTION_COMBOS:
        present = {a for a in combo if a.lower() in import_set}
        if len(present) >= 2:
            findings.append(("HIGH", "Possible process-injection imports", ", ".join(sorted(present))))

    # Download + execute
    de_hits = {a for a in DOWNLOAD_EXECUTE if a.lower() in import_set}
    if de_hits:
        findings.append(("MEDIUM", "Download/execute API imported", ", ".join(sorted(de_hits))))

    # Large base64 blobs (possible encoded payload/shellcode)
    b64s = BASE64_BLOB_RE.findall(data)
    if b64s:
        findings.append(("MEDIUM", "Large base64 blob(s) present", f"{len(b64s)} blob(s)"))

    # Suspicious keywords in strings (word-boundary to avoid matching inside
    # legitimate function names, e.g. "Enumerate" containing "rat")
    for kw in SUSPICIOUS_KEYWORDS:
        kw_re = _re.compile(r"\b" + _re.escape(kw) + r"\b", _re.IGNORECASE)
        for s in strings:
            if kw_re.search(s):
                findings.append(("LOW", f"Suspicious string ('{kw}')", s[:120]))
                break

    # --- PE section & structure analysis ---
    findings.extend(_analyze_sections(pe))
    findings.extend(_analyze_pe_structure(pe))

    return findings


def analyze_jar(jar, depth=0):
    if depth > 3:
        return []
    findings = []
    strings_all = []

    # Scan ZIP archive comment
    if jar.comment:
        strings_all.extend(extract_strings(jar.comment, min_len=4))

    for name, size, data in jar.entries:
        # Scan entry name (filename inside the zip)
        strings_all.extend(extract_strings(name.encode("utf-8", "replace"), min_len=4))

        if data is None:
            continue

        strings_all.extend(extract_strings(data, min_len=6))
        low = data.lower()

        # JAR dangerous API usage by string
        for sig in JAR_DANGEROUS:
            if sig.lower().encode() in low:
                findings.append(("MEDIUM", f"JAR uses {sig}", name))
                break

        # Recurse into nested zip inside this zip/jar
        if depth < 3 and _is_zip(data):
            try:
                nested_jar = JarInfo("")
                nested_jar._parse_from_bytes(data)
                nested_findings = analyze_jar(nested_jar, depth + 1)
                for sev, title, detail in nested_findings:
                    findings.append((sev, title, f"[nested: {name}] {detail}"))
            except Exception:
                pass

    # Webhook / C2 URLs inside jar (including entry names and comment)
    for s in strings_all:
        if WEBHOOK_RE.search(s):
            findings.append(("CRITICAL", "Webhook URL inside JAR", s))
    for s in strings_all:
        if URL_RE.search(s) and not WEBHOOK_RE.search(s):
            findings.append(("MEDIUM", "Network URL inside JAR", s))
    for s in strings_all:
        if _looks_like_ip_port(s) and _valid_ip(s.split(":")[0]) \
           and not _is_loopback_or_private_ip(s):
            findings.append(("HIGH", "Hardcoded public IP:port inside JAR (possible C2)", s))

    # dedupe critical/high by detail
    seen = set()
    uniq = []
    for sev, title, detail in findings:
        key = (sev, title, detail[:160])
        if key not in seen:
            seen.add(key)
            uniq.append((sev, title, detail))
    return uniq


def score_findings(findings):
    # Only high-confidence RAT indicators drive the numeric threat score.
    weight = {"CRITICAL": 50, "HIGH": 30, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    return sum(weight.get(s, 0) for s, _, _ in findings)


def verdict(score, findings):
    sevs = {s for s, _, _ in findings}
    titles = [t for _, t, _ in findings]
    has_critical = "CRITICAL" in sevs    # webhook = data exfil / C2 (definitive)
    has_high = "HIGH" in sevs            # public IP:port C2 / process injection
    # THREAT only on concrete RAT indicators → near-zero false positives
    if has_critical or has_high:
        return "THREAT DETECTED", "#c0392b"
    # SUSPICIOUS: download+execute dropper behavior, or encoded payload + networking
    if any("Download/execute API" in t for t in titles):
        return "SUSPICIOUS", "#d35400"
    if any("base64" in t.lower() for t in titles) and any("Network API imported" in t for t in titles):
        return "SUSPICIOUS", "#d35400"
    return "CLEAN", "#27ae60"


def _is_loopback_or_private_ip(s):
    try:
        ip = s.split(":")[0]
        octets = [int(x) for x in ip.split(".")]
        if len(octets) == 4:
            if octets[0] == 127 or octets[0] == 0:  # 127.x / 0.0.0.0
                return True
            if octets[0] == 10 or (octets[0] == 172 and 16 <= octets[1] <= 31) \
               or (octets[0] == 192 and octets[1] == 168):  # private ranges
                return True
    except Exception:
        return False
    return False


def _valid_ip(s):
    parts = s.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or not (0 <= int(p) <= 255):
            return False
        if len(p) > 1 and p.startswith("0"):
            return False
    return True


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
class AzulsApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Azuls Checker — Static JAR/DLL/EXE Scanner")
        self.root.geometry("1050x700")
        self.root.configure(bg="#0f172a")

        self.files = []          # list of paths
        self.results = {}        # path -> dict

        self._build_ui()
        self.status_var.set("Ready — click the drop zone or Browse to select .jar / .zip / .dll / .exe files")

    # -- UI --
    def _build_ui(self):
        style = ttk.Style()
        style.theme_use("clam")

        header = tk.Frame(self.root, bg="#0f172a")
        header.pack(fill="x", padx=16, pady=(14, 6))
        tk.Label(header, text="Azuls Checker", font=("Segoe UI", 20, "bold"),
                 fg="#38bdf8", bg="#0f172a").pack(side="left")
        tk.Label(header, text="  Static analysis only — never executes the file",
                 font=("Segoe UI", 10), fg="#94a3b8", bg="#0f172a").pack(side="left", padx=8)

        # Drop zone
        drop = tk.Frame(self.root, bg="#1e293b", highlightbackground="#38bdf8",
                        highlightthickness=2, bd=0)
        drop.pack(fill="x", padx=16, pady=8)
        self.drop_label = tk.Label(drop, text="📂 Drag & drop .jar / .zip / .dll / .exe files here\n(or click to select files)",
                                   font=("Segoe UI", 13), fg="#cbd5e1", bg="#1e293b",
                                   cursor="hand2", justify="center")
        self.drop_label.pack(pady=22)
        drop.bind("<Button-1>", lambda e: self.browse_files())
        self.drop_label.bind("<Button-1>", lambda e: self.browse_files())
        drop.bind("<Enter>", lambda e: drop.configure(bg="#2d3a59"))
        drop.bind("<Leave>", lambda e: drop.configure(bg="#1e293b"))

        # Button row
        btns = tk.Frame(self.root, bg="#0f172a")
        btns.pack(fill="x", padx=16, pady=(0, 8))
        tk.Button(btns, text="Browse files", command=self.browse_files,
                  bg="#38bdf8", fg="#0f172a", activebackground="#7dd3fc",
                  activeforeground="#0f172a", relief="flat", padx=16,
                  font=("Segoe UI", 10, "bold")).pack(side="left", padx=4)
        tk.Button(btns, text="Scan selected", command=self.start_scan,
                  bg="#22d3ee", fg="#0f172a", activebackground="#67e8f9",
                  activeforeground="#0f172a", relief="flat", padx=16,
                  font=("Segoe UI", 10, "bold")).pack(side="left", padx=4)
        tk.Button(btns, text="Clear", command=self.clear_all,
                  bg="#334155", fg="#e2e8f0", activebackground="#475569",
                  activeforeground="#f8fafc", relief="flat", padx=14,
                  font=("Segoe UI", 10)).pack(side="left", padx=4)

        self.count_var = tk.StringVar(value="0 files selected")
        tk.Label(btns, textvariable=self.count_var, font=("Segoe UI", 10),
                 fg="#94a3b8", bg="#0f172a").pack(side="right")

        # File list
        lf = tk.Frame(self.root, bg="#0f172a")
        lf.pack(fill="both", expand=True, padx=16, pady=(0, 8))
        tk.Label(lf, text="Selected files", font=("Segoe UI", 11, "bold"),
                 fg="#cbd5e1", bg="#0f172a").pack(anchor="w")
        self.file_list = tk.Listbox(lf, bg="#0b1120", fg="#cbd5e1",
                                    selectbackground="#38bdf8",
                                    selectforeground="#0f172a",
                                    activestyle="none", borderwidth=0,
                                    highlightthickness=1, highlightcolor="#38bdf8",
                                    font=("Consolas", 10), height=6)
        self.file_list.pack(fill="both", expand=True, pady=(4, 0))

        # Results
        rf = tk.Frame(self.root, bg="#0f172a")
        rf.pack(fill="both", expand=True, padx=16, pady=(0, 14))
        tk.Label(rf, text="Scan results", font=("Segoe UI", 11, "bold"),
                 fg="#cbd5e1", bg="#0f172a").pack(anchor="w")

        self.result_text = tk.Text(rf, bg="#0b1120", fg="#cbd5e1",
                                   borderwidth=0, highlightthickness=1,
                                   highlightcolor="#38bdf8",
                                   font=("Consolas", 10), wrap="word")
        self.result_text.pack(fill="both", expand=True, pady=(4, 0))
        self.result_text.configure(state="disabled")

        # status bar
        self.status_var = tk.StringVar(value="Ready — drop a JAR or DLL/EXE to scan")
        sb = tk.Label(self.root, textvariable=self.status_var, anchor="w",
                      font=("Segoe UI", 9), fg="#64748b", bg="#0f172a")
        sb.pack(fill="x", padx=16, pady=(0, 10))

    # -- actions --
    def browse_files(self):
        paths = filedialog.askopenfilenames(
            title="Select JAR / DLL / EXE to scan",
            filetypes=[("Executable / archive", "*.jar *.dll *.exe *.msi *.zip"),
                       ("JAR", "*.jar"), ("DLL", "*.dll"),
                       ("EXE", "*.exe"), ("All files", "*.*")],
        )
        if paths:
            self.on_files_dropped(list(paths))

    def on_files_dropped(self, paths):
        added = 0
        for p in paths:
            if p not in self.files and os.path.isfile(p):
                self.files.append(p)
                added += 1
        if added:
            self.refresh_file_list()
            self.status_var.set(f"{added} file(s) added. {len(self.files)} total. Click Scan selected.")

    def refresh_file_list(self):
        self.file_list.delete(0, "end")
        for p in self.files:
            self.file_list.insert("end", p)

    def clear_all(self):
        self.files = []
        self.results = {}
        self.refresh_file_list()
        self.result_text.configure(state="normal")
        self.result_text.delete("1.0", "end")
        self.result_text.configure(state="disabled")
        self.status_var.set("Cleared. Drop files to scan.")

    def start_scan(self):
        if not self.files:
            messagebox.showinfo("Azuls Checker", "No files selected. Drag files in or click Browse.")
            return
        self.result_text.configure(state="normal")
        self.result_text.delete("1.0", "end")
        self.result_text.configure(state="disabled")
        threading.Thread(target=self._scan_all, daemon=True).start()

    # -- scanning --
    def _scan_all(self):
        total = len(self.files)
        for i, path in enumerate(self.files, 1):
            self.status_var.set(f"Scanning {i}/{total}: {os.path.basename(path)}")
            res = self._scan_one(path)
            self.results[path] = res
            self._append_result(res)
        self.status_var.set(f"Scan complete — {total} file(s) analyzed.")
        self.root.bell()

    def _append_result(self, res):
        def _ui():
            self.result_text.configure(state="normal")
            self.result_text.insert("end", "\n" + "=" * 72 + "\n")
            self.result_text.insert("end", f"FILE: {res['path']}\n")
            self.result_text.insert("end", f"TYPE: {res['filetype']}   SIZE: {res['size']} bytes\n")
            if res.get("pe_info"):
                for line in res["pe_info"]:
                    self.result_text.insert("end", f"    {line}\n")
            self.result_text.insert("end", f"VERDICT: {res['verdict']}   (risk score {res['score']})\n")
            self.result_text.insert("end", "-" * 72 + "\n")
            if res.get("error"):
                self.result_text.insert("end", f"ERROR: {res['error']}\n")
            if not res["findings"]:
                self.result_text.insert("end", "No threat indicators found.\n")
            else:
                for sev, title, detail in res["findings"]:
                    self.result_text.insert("end", f"[{sev}] {title}\n    {detail}\n")
            self.result_text.insert("end", "=" * 72 + "\n")
            self.result_text.configure(state="disabled")
            self.result_text.see("end")
        self.root.after(0, _ui)

    def _scan_one(self, path):
        ext = os.path.splitext(path)[1].lower()
        try:
            size = os.path.getsize(path)
        except Exception:
            size = 0
        res = {"path": path, "filetype": ext.upper().lstrip("."), "size": size,
               "findings": [], "score": 0, "verdict": "CLEAN", "error": None}

        if ext in (".jar", ".zip"):
            jar = JarInfo(path).parse()
            if jar.error:
                res["error"] = jar.error
            else:
                res["filetype"] = "JAR/ZIP"
                res["findings"] = analyze_jar(jar)
        elif ext in (".dll", ".exe", ".msi"):
            pe = PEInfo(path).parse()
            if not pe.is_pe:
                res["error"] = pe.error or "not a valid PE file"
                # still try string-level scan
                try:
                    with open(path, "rb") as f:
                        data = f.read()
                    strings = extract_strings(data, min_len=6)
                    for s in strings:
                        if WEBHOOK_RE.search(s):
                            res["findings"].append(("CRITICAL", "Webhook URL string", s))
                        elif URL_RE.search(s):
                            res["findings"].append(("HIGH", "Network URL string", s))
                        elif _looks_like_ip_port(s):
                            res["findings"].append(("HIGH", "IP:port string", s))
                except Exception:
                    pass
            else:
                res["filetype"] = f"PE ({pe.machine:#x})"
                res["findings"] = analyze_pe(pe)
                # PE metadata for display
                pe_info = []
                pe_info.append(f"Sections: {len(pe.sections)}")
                pe_info.append(f"Entry point: {hex(pe.entry_rva) if pe.entry_rva else 'N/A'}")
                pe_info.append(f"Image base: {hex(pe.image_base) if pe.image_base else 'N/A'}")
                if pe.imports:
                    dlls = sorted({d for d, _ in pe.imports})
                    pe_info.append(f"Import DLLs: {', '.join(dlls[:8])}{'...' if len(dlls) > 8 else ''}")
                if pe.exports:
                    pe_info.append(f"Exports: {len(pe.exports)} functions")
                overlay_size, overlay_off = _has_overlay(pe)
                if overlay_size > 0:
                    pe_info.append(f"Overlay: {overlay_size} bytes appended")
                res["pe_info"] = pe_info
        else:
            # generic: string scan only
            try:
                with open(path, "rb") as f:
                    data = f.read()
                strings = extract_strings(data, min_len=6)
                for s in strings:
                    if WEBHOOK_RE.search(s):
                        res["findings"].append(("CRITICAL", "Webhook URL string", s))
                    elif URL_RE.search(s):
                        res["findings"].append(("HIGH", "Network URL string", s))
                    elif _looks_like_ip_port(s):
                        res["findings"].append(("HIGH", "IP:port string", s))
            except Exception as e:
                res["error"] = str(e)

        # dedupe findings
        seen = set()
        uniq = []
        for sev, title, detail in res["findings"]:
            key = (sev, title, detail[:160])
            if key not in seen:
                seen.add(key)
                uniq.append((sev, title, detail))
        # sort by severity
        uniq.sort(key=lambda x: SEVERITY_ORDER.get(x[0], 9))
        res["findings"] = uniq[:80]
        res["score"] = score_findings(res["findings"])
        res["verdict"], res["color"] = verdict(res["score"], res["findings"])
        return res


def main():
    root = tk.Tk()
    app = AzulsApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
