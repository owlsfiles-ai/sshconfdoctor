#!/usr/bin/env python3
"""sshconfdoctor - filesystem-aware audit of an OpenSSH *client* config.

Browser linters see pasted text. They cannot see that your IdentityFile
does not exist, that its permissions are so open ssh silently ignores
the key, that an Include glob matched nothing, or that ProxyJump loops
through an included file. This tool reads the real files (stat only -
it never opens a private key), follows Include, and models OpenSSH's
first-obtained-value-wins rule to name shadowed settings.

Read-only. Stdlib only. Linux/macOS paths; Linux first.
"""
import argparse
import fnmatch
import glob
import json
import os
import shlex
import stat
import sys

VERSION = "0.1.2"

# Keywords that accumulate instead of first-wins (ssh_config(5)).
MULTI = {"identityfile", "certificatefile", "localforward",
         "remoteforward", "dynamicforward", "sendenv", "setenv",
         "globalknownhostsfile", "userknownhostsfile"}
# sshd_config-only keywords: in a client config ssh aborts with
# "Bad configuration option".
SERVER_ONLY = {"permitrootlogin", "allowusers", "denyusers",
               "allowgroups", "denygroups", "authorizedkeysfile",
               "usepam", "x11forwarding", "permitopen", "maxauthtries",
               "clientaliveinterval", "logingracetime", "banner",
               "subsystem", "forcecommand", "chrootdirectory",
               "listenaddress", "hostkey", "acceptenv", "strictmodes",
               "maxsessions", "permittty", "authorizedkeyscommand",
               "allowtcpforwarding", "maxstartups",
               "authenticationmethods", "allowagentforwarding",
               "allowstreamlocalforwarding"}


class Finding:
    def __init__(self, level, where, message):
        self.level, self.where, self.message = level, where, message

    def dict(self):
        return {"level": self.level, "where": self.where,
                "message": self.message}


MAX_FILE_BYTES = 5_000_000
MAX_FILES = 512

def parse_file(path, base_dir, findings, depth=0, stack=(), seq=None,
               counter=None):
    if seq is None:
        seq = [0]
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > MAX_FILES:
        findings.append(Finding("error", path,
                                "too many included files; stopped"))
        return []
    """Return list of blocks: {patterns, file, line, options:[(kw,val,file,line)]}.

    Include is expanded in place (OpenSSH splices it where it appears).
    A global prelude before any Host is a block with patterns ['*']-like
    semantics but kept distinct: it applies to everything and, being
    first, shadows later settings of the same keyword.
    """
    blocks = []
    if depth > 8:
        findings.append(Finding("error", path, "Include nested too deep"))
        return blocks
    real = os.path.realpath(path)
    if real in stack:
        findings.append(Finding("error", path, "Include cycle"))
        return blocks
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            findings.append(Finding("error", path,
                                    "config is not a regular file"))
            return blocks
        if st.st_size > MAX_FILE_BYTES:
            findings.append(Finding("error", path,
                                    "config file too large; not read"))
            return blocks
        if stat.S_IMODE(st.st_mode) & 0o022:
            findings.append(Finding(
                "error", path,
                "config is group/other-writable (mode %03o); anyone who "
                "can edit it controls your ProxyCommand"
                % stat.S_IMODE(st.st_mode)))
        if st.st_uid not in (0, os.geteuid()):
            findings.append(Finding(
                "warning", path,
                "config owned by uid %d, not you or root; ssh may "
                "reject it (bad owner)" % st.st_uid))
        with open(path, "rb") as f:
            raw_bytes = f.read(MAX_FILE_BYTES + 1)
        if raw_bytes.startswith(b"\xef\xbb\xbf"):
            findings.append(Finding(
                "error", path,
                "file starts with a UTF-8 BOM; ssh aborts on it"))
        lines = raw_bytes.decode("utf-8", "replace").splitlines()
    except OSError as e:
        findings.append(Finding("error", path, "cannot read: %s" % e))
        return blocks
    current = {"patterns": None, "file": path, "line": 0, "options": []}
    blocks.append(current)
    current_final = False
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Keyword value, Keyword=value, Keyword = value. A '#' starts a
        # comment only when preceded by whitespace outside the value's
        # first token for our purposes; keep it simple and documented:
        # trailing comments are stripped for single-token values below.
        if "=" in line and (line.index("=") < len(line.split()[0]) + 1):
            kw, _, val = line.partition("=")
            kw, val = kw.strip(), val.strip()
        else:
            parts = line.split(None, 1)
            kw = parts[0]
            val = parts[1].strip() if len(parts) > 1 else ""
            if val.startswith("="):
                val = val[1:].strip()
        key = kw.lower()
        if key == "include":
            if not val:
                findings.append(Finding(
                    "error", "%s:%d" % (path, lineno),
                    "Include with no argument; ssh aborts"))
                continue
            conditional = current["patterns"] is not None
            if conditional:
                findings.append(Finding(
                    "warning", "%s:%d" % (path, lineno),
                    "Include inside a Host/Match block is conditional in "
                    "OpenSSH: included Host blocks do not become "
                    "top-level hosts; verify with ssh -G"))
            saved = current
            for pattern in _split_value(val):
                if "%h" in pattern or "%r" in pattern:
                    findings.append(Finding(
                        "warning", "%s:%d" % (path, lineno),
                        "Include %r uses a per-host token; not followed "
                        "statically" % pattern))
                    continue
                pattern = (pattern.replace("%%", "\0")
                           .replace("%d", os.path.expanduser("~"))
                           .replace("%u", os.environ.get("USER", ""))
                           .replace("\0", "%"))
                expanded = os.path.expanduser(pattern)
                if not os.path.isabs(expanded):
                    expanded = os.path.join(base_dir, expanded)
                matches = sorted(glob.glob(expanded, include_hidden=True))
                if not matches:
                    findings.append(Finding(
                        "warning", "%s:%d" % (path, lineno),
                        "Include %r matched no files; settings you think "
                        "are loaded are not" % pattern))
                files = [m for m in matches if not os.path.isdir(m)]
                if matches and not files:
                    findings.append(Finding(
                        "warning", "%s:%d" % (path, lineno),
                        "Include %r matched only directories; no "
                        "settings were loaded" % pattern))
                for m in files:
                    sub = parse_file(m, base_dir, findings, depth + 1,
                                     stack + (real,), seq, counter)
                    for b in sub:
                        if b["patterns"] is None:
                            saved["options"].extend(b["options"])
                        else:
                            # Conditional or not, keep the block so its
                            # dangerous options/keys are still audited;
                            # the warning above marks the condition.
                            blocks.append(b)
            current = saved  # context after Include is the includer's
            continue
        if key == "host":
            if not val:
                findings.append(Finding(
                    "error", "%s:%d" % (path, lineno),
                    "Host with no pattern; ssh aborts"))
            current = {"patterns": [t.strip('"') for t in val.split()],
                       "file": path, "line": lineno, "options": []}
            blocks.append(current)
            current_final = False
            continue
        if key == "match":
            criteria = val.lower().split()
            pats = ["*"] if criteria in (["all"], ["final", "all"],
                                         ["all", "final"]) \
                else ["<match:%s>" % val]
            current = {"patterns": pats, "file": path,
                       "line": lineno, "options": []}
            blocks.append(current)
            current_final = "final" in criteria
            if "canonical" in criteria:
                findings.append(Finding(
                    "warning", "%s:%d" % (path, lineno),
                    "Match canonical is evaluated after hostname "
                    "canonicalization; this audit's model is incomplete "
                    "for it"))
            if any(c == "exec" or c.startswith("exec=")
                   for c in criteria):
                findings.append(Finding(
                    "warning", "%s:%d" % (path, lineno),
                    "Match exec runs a shell command on every ssh "
                    "invocation matching here; verify it is yours"))
            continue
        if not val:
            findings.append(Finding(
                "error", "%s:%d" % (path, lineno),
                "%s with no argument; ssh aborts with 'missing argument'"
                % kw))
            continue
        seq[0] += 1
        # Match final runs in a second pass: it never beats a value
        # obtained in the first pass, wherever it sits in the file.
        order = seq[0] + (10 ** 9 if current_final else 0)
        current["options"].append((key, val, path, lineno, order))
    return blocks


def _split_value(val):
    try:
        return shlex.split(val)
    except ValueError:
        return val.split()


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def audit(config_path, home=None, ssh_home=None):
    home = home or os.path.expanduser("~")
    # OpenSSH resolves relative Include/IdentityFile against ~/.ssh
    # (or /etc/ssh for the system config), never the config's folder
    # or the working directory.
    if ssh_home is None:
        ssh_home = "/etc/ssh" if os.path.dirname(
            os.path.abspath(os.path.expanduser(config_path))) == "/etc/ssh" \
            else os.path.join(home, ".ssh")
    findings = []
    config_path = os.path.expanduser(config_path)
    if not os.path.isfile(config_path):
        return [Finding("error", config_path, "config file does not exist")], []
    ssh_dir = os.path.dirname(os.path.abspath(config_path))
    if os.path.isdir(ssh_dir) and _mode(ssh_dir) & 0o022:
        findings.append(Finding(
            "warning", ssh_dir,
            "config directory is group/other-writable (mode %03o)"
            % _mode(ssh_dir)))
    blocks = parse_file(config_path, ssh_home, findings)

    # First unconditional value per keyword: a dangerous later value
    # that can never take effect is a warning, not an effective error.
    first_uncond = {}
    for b in blocks:
        if b["patterns"] is None or b["patterns"] == ["*"]:
            for k2, _v2, _p2, _l2, s2 in b["options"]:
                if k2 not in first_uncond or s2 < first_uncond[k2]:
                    first_uncond[k2] = s2
    # Per-option checks + identity files on disk.
    for b in blocks:
        if b["patterns"] and all(p.startswith("!") for p in b["patterns"]):
            continue  # negated-only block can never apply
        for key, val, path, lineno, _seq in b["options"]:
            where = "%s:%d" % (path, lineno)
            v = val.split()[0] if val.split() else val
            shadowed_dead = (key in first_uncond
                             and _seq > first_uncond[key]
                             and b["patterns"] not in (None, ["*"]))
            if key in SERVER_ONLY:
                findings.append(Finding(
                    "error", where,
                    "%s is an sshd_config (server) keyword; in a client "
                    "config ssh aborts with 'Bad configuration option'"
                    % key))
            elif key == "port":
                if not (v.isascii() and v.isdigit()) or not (
                        1 <= int(v) <= 65535):
                    findings.append(Finding(
                        "error", where, "Port %r is not 1-65535" % v))
            elif key == "stricthostkeychecking" and v.lower() in ("no", "off"):
                findings.append(Finding(
                    "warning" if shadowed_dead else "error", where,
                    "StrictHostKeyChecking %s: any machine can impersonate "
                    "this host; use accept-new if you must" % v))
            elif key in ("userknownhostsfile", "globalknownhostsfile"):
                toks = _split_value(val)
                if toks and all(t in ("/dev/null", "none") for t in toks):
                    findings.append(Finding(
                        "error", where,
                        "%s %s: host keys are never remembered, so a "
                        "swapped key is undetectable" % (key, val)))
            elif key == "forwardagent" and v.lower() not in (
                    "no", "false", "off"):
                findings.append(Finding(
                    "warning", where,
                    "ForwardAgent %s: root on the remote host can use "
                    "your agent to impersonate you elsewhere" % v))
            elif key in ("forwardx11", "forwardx11trusted") and \
                    v.lower() in ("yes", "true", "on"):
                findings.append(Finding(
                    "warning", where,
                    "ForwardX11/Trusted yes: remote programs can read your "
                    "screen/keyboard via X11; prefer ForwardX11Trusted "
                    "only where needed, or off"))
            elif key == "knownhostscommand":
                findings.append(Finding(
                    "warning", where,
                    "KnownHostsCommand executes a command to fetch host "
                    "keys; verify it is yours"))
            elif key == "localcommand":
                findings.append(Finding(
                    "warning", where,
                    "LocalCommand executes locally on connect (with "
                    "PermitLocalCommand); verify it is yours"))
            elif key == "proxycommand":
                findings.append(Finding(
                    "warning", where,
                    "ProxyCommand executes a shell command on connect; "
                    "verify it is yours"))
            elif key == "canonicalizehostname" and v.lower() != "no":
                findings.append(Finding(
                    "warning", where,
                    "CanonicalizeHostname %s rewrites the host name "
                    "before Host matching; shadowing/ProxyJump results "
                    "here are incomplete" % v))
            elif key == "identityfile":
                _check_identity(val, where, ssh_home, findings)
            elif key == "certificatefile":
                _check_identity(val, where, ssh_home, findings,
                                certificate=True)

    _check_shadowing(blocks, findings)
    _check_proxyjump(blocks, findings)
    return findings, blocks


def _check_identity(val, where, ssh_home, findings, certificate=False):
    toks = _split_value(val)
    token = toks[0] if toks else ""
    if token in ("/dev/null", "none"):
        return
    if "%h" in token or "%r" in token or "%n" in token:
        findings.append(Finding(
            "warning", where,
            "IdentityFile %s uses a per-host token; not checked "
            "statically" % token))
        return
    token = (token.replace("%%", "\0")
             .replace("%d", os.path.expanduser("~"))
             .replace("%u", os.environ.get("USER", ""))
             .replace("\0", "%"))
    path = os.path.expanduser(token)
    if not os.path.isabs(path):
        path = os.path.join(ssh_home, path)
    if token.endswith(".pub") and not certificate:
        findings.append(Finding(
            "warning", where,
            "IdentityFile points at a public key (.pub): that only "
            "works when the private key is loaded in ssh-agent"))
        if not os.path.exists(path):
            findings.append(Finding(
                "error", where,
                "IdentityFile %s does not exist" % token))
        return
    if not os.path.exists(path):
        findings.append(Finding(
            "error", where, "%s %s does not exist"
            % ("CertificateFile" if certificate else "IdentityFile",
               token)))
        return
    if os.path.isdir(path):
        findings.append(Finding(
            "error", where, "%s %s is a directory"
            % ("CertificateFile" if certificate else "IdentityFile",
               token)))
        return
    try:
        st = os.stat(path)
    except OSError as e:
        findings.append(Finding("error", where, "cannot stat %s: %s"
                                % (token, e.strerror)))
        return
    if not stat.S_ISREG(st.st_mode):
        findings.append(Finding(
            "error", where, "%s %s is not a regular file"
            % ("CertificateFile" if certificate else "IdentityFile",
               token)))
        return
    if not certificate and st.st_uid not in (0, os.geteuid()):
        findings.append(Finding(
            "warning", where,
            "private key %s owned by uid %d, not you; ssh may ignore "
            "it" % (token, st.st_uid)))
    mode = stat.S_IMODE(st.st_mode)  # stat only; contents never read
    if not certificate and not mode & 0o400:
        findings.append(Finding(
            "error", where,
            "private key %s mode %03o is not owner-readable; ssh "
            "cannot load it" % (token, mode)))
    if certificate:
        return
    if mode & 0o077:
        findings.append(Finding(
            "error", where,
            "private key %s mode %03o is too open: ssh silently ignores "
            "keys accessible by group/other (chmod 600)" % (token, mode)))


def _pattern_matches(pattern, alias):
    """OpenSSH host patterns: * and ? only, case-sensitive; [ ] is
    literal. Iterative DP, so *-heavy patterns cannot backtrack."""
    if pattern.startswith("!"):
        return False
    # dp[j] = pattern prefix matches alias[:j]
    dp = [True] + [False] * len(alias)
    for pc in pattern:
        ndp = [False] * (len(alias) + 1)
        if pc == "*":
            seen = False
            for j in range(len(alias) + 1):
                seen = seen or dp[j]
                ndp[j] = seen
        elif pc == "?":
            for j in range(1, len(alias) + 1):
                ndp[j] = dp[j - 1]
        else:
            for j in range(1, len(alias) + 1):
                ndp[j] = dp[j - 1] and alias[j - 1] == pc
        dp = ndp
    return dp[len(alias)]


def _check_shadowing(blocks, findings):
    """First obtained value wins: a later setting of the same keyword
    for a host an earlier block already matched is dead text."""
    # alias -> {keyword: (file, line)} from earlier blocks that match it
    aliases = []
    for b in blocks:
        if b["patterns"]:
            for p in b["patterns"]:
                if p.startswith(("!", "<")):
                    continue
                # Representative alias so wildcard-only configs and
                # repeated Host * are still audited.
                aliases.append(p.replace("*", "x").replace("?", "x"))
        for k2, v2, _p2, _l2, _s2 in b["options"]:
            if k2 == "proxyjump":
                aliases.extend(_jump_targets(v2))
    for alias in sorted(set(aliases)):
        seen = {}
        flat = []
        for b in blocks:
            pats = b["patterns"]
            applies = pats is None or any(
                _pattern_matches(p, alias) for p in pats)
            if pats and any(p.startswith("!") and
                            _pattern_matches(p[1:], alias) for p in pats):
                applies = False
            if not applies:
                continue
            # A later "Host *" default shadowed for this alias is
            # normal layering, not dead intent; only flag when the
            # later block specifically targets this alias.
            specific = bool(pats) and any(
                p == alias or (p != "*" and not p.startswith(("!", "<"))
                               and _pattern_matches(p, alias))
                for p in pats)
            uncond = pats is None or pats == ["*"]
            for opt in b["options"]:
                flat.append((opt[4], specific, uncond, opt))
        for _seq, specific, uncond, (key, val, path, lineno, _s) in \
                sorted(flat):
            if key in MULTI:
                continue
            if key in seen and (specific or (uncond and seen[key][2])):
                f0, l0 = seen[key][0], seen[key][1]
                findings.append(Finding(
                    "warning", "%s:%d" % (path, lineno),
                    "for host %r, %s here never takes effect: first "
                    "value wins and %s:%d already set it"
                    % (alias, key, f0, l0)))
            elif key not in seen:
                seen[key] = (path, lineno, uncond)


def _jump_targets(val):
    out = []
    for hop in val.split(","):
        hop = hop.strip()
        if not hop or hop.lower() == "none":
            continue
        if "://" in hop:
            hop = hop.split("://", 1)[1].split("/")[0]
        hop = hop.rsplit("@", 1)[-1]
        if hop.startswith("[") and "]" in hop:
            hop = hop[1:hop.index("]")]
        elif hop.count(":") == 1:
            hop = hop.split(":")[0]
        out.append(hop)
    return out


def _check_proxyjump(blocks, findings):
    aliases = []
    for b in blocks:
        if b["patterns"]:
            for p in b["patterns"]:
                if not p.startswith(("!", "<")):
                    rep = p.replace("*", "x").replace("?", "x")
                    if rep not in aliases:
                        aliases.append(rep)
        for k2, v2, _p2, _l2, _s2 in b["options"]:
            if k2 == "proxyjump":
                for t in _jump_targets(v2):
                    if t not in aliases:
                        aliases.append(t)
    # Effective ProxyJump per alias: first matching block wins, and a
    # "Host *" ProxyJump applies to the bastion itself (classic loop).
    graph, where_of = {}, {}
    for alias in aliases:
        flat = []
        for b in blocks:
            pats = b["patterns"]
            applies = pats is None or any(
                _pattern_matches(p, alias) for p in pats)
            if pats and any(p.startswith("!") and
                            _pattern_matches(p[1:], alias) for p in pats):
                applies = False
            if not applies:
                continue
            flat.extend(o for o in b["options"] if o[0] == "proxyjump")
        if flat:
            _k, val, path, lineno, _s = min(flat, key=lambda o: o[4])
            graph[alias] = _jump_targets(val)
            where_of[alias] = "%s:%d" % (path, lineno)
    WHITE, GREY, BLACK = 0, 1, 2
    color = {n: WHITE for n in graph}
    for start in list(graph):
        if color[start] != WHITE:
            continue
        stack = [(start, iter(graph.get(start, [])), [start])]
        color[start] = GREY
        while stack:
            node, it, trail = stack[-1]
            advanced = False
            for nxt in it:
                if nxt not in graph:
                    continue
                if color[nxt] == GREY:
                    findings.append(Finding(
                        "error", where_of.get(node, node),
                        "ProxyJump cycle: %s"
                        % " -> ".join(trail + [nxt])))
                elif color[nxt] == WHITE:
                    color[nxt] = GREY
                    stack.append((nxt, iter(graph.get(nxt, [])),
                                  trail + [nxt]))
                    advanced = True
                    break
            if not advanced:
                color[node] = BLACK
                stack.pop()

def main(argv=None):
    p = argparse.ArgumentParser(
        prog="sshconfdoctor",
        description="Filesystem-aware audit of ~/.ssh/config (read-only; "
                    "private keys are stat'ed, never read).")
    p.add_argument("config", nargs="?", default="~/.ssh/config")
    p.add_argument("--json", action="store_true")
    p.add_argument("--share", action="store_true",
                   help="redact your home directory from output")
    p.add_argument("--version", action="version",
                   version="sshconfdoctor " + VERSION)
    args = p.parse_args(argv)
    findings, blocks = audit(args.config)
    home = os.path.expanduser("~")
    rows = [f.dict() for f in findings]
    if args.share and home:
        def _redact(obj):
            if isinstance(obj, str):
                if obj == home:
                    return "~"
                if obj.startswith(home + "/"):
                    return "~" + obj[len(home):]
                return obj.replace(home + "/", "~/")
            if isinstance(obj, dict):
                return {k: _redact(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_redact(v) for v in obj]
            return obj
        rows = _redact(rows)
    if args.json:
        print(json.dumps({"version": VERSION, "findings": rows},
                         indent=2, ensure_ascii=False))
    elif not rows:
        print("No findings. (Checked permissions, identity files on disk, "
              "Include, first-wins shadowing, ProxyJump cycles, and "
              "dangerous options.)")
    else:
        for r in rows:
            clean = lambda t: "".join(
                "\\u%04x" % ord(c) if ord(c) < 0x20 or ord(c) == 0x7f
                else c for c in str(t))
            print("%s %s: %s" % (r["level"].upper(), clean(r["where"]),
                                 clean(r["message"])))
    return 1 if any(r["level"] == "error" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
