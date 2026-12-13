"""
Pseudonymizing Elastic client for benchmark runs.

The replay harness replaces real host names, user names and IPs in each
benchmark alert with pseudonyms ("benchmark-host", "benchmark-user",
10.255.0.x / 203.0.113.x) so the LLM cannot infer the label from lab
identities. Enrichment, however, has to query Elasticsearch with the REAL
identities, or every lookup silently finds nothing.

This wrapper sits between the agents and the real ElasticClient (or any
other enrichment source keyed on identities, e.g. the scanner allowlist):
- arguments going to Elastic are translated pseudonym -> real value;
- every string coming back is translated real value -> pseudonym, so the
  LLM never sees the real identity through enrichment either.

The harness sets ``identity`` before each alert. With no identity set the
wrapper is a transparent pass-through.

With ``register_unknown`` (the harness's Elastic proxy, ADR-019) a host, user or
IP that Elastic returns but the alert did not contain also gets a pseudonym
("benchmark-host-2", "benchmark-user-2", the next free 10.255.0.x / 203.0.113.x)
instead of passing through under its real name; the new pseudonym is added to
the identity, so a later tool call that names it is translated back. ``scrub``
is applied to every result last (the harness passes its lab-artifact scrub).
"""
import ipaddress
import re
from typing import Any, Callable, Dict, List, Optional

# Result keys whose string value is a host / user / IP (integrations/elastic_client.py).
HOST_KEYS = ("host", "host_name", "hostname", "computer_name")
USER_KEYS = ("user", "user_name", "target_user")
IP_KEYS = ("ip", "source_ip", "destination_ip")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d])")


class PseudonymizedElasticClient:
    ARG_KINDS = {"host_name": "hosts", "user_name": "users", "ip": "ips",
                 "source_ip": "ips", "destination_ip": "ips"}

    def __init__(self, inner, register_unknown: bool = False,
                 scrub: Optional[Callable[[Any], Any]] = None,
                 keep_user: Optional[Callable[[str], bool]] = None):
        self.inner = inner
        self.identity: Dict[str, Dict[str, str]] = {}
        self.register_unknown = register_unknown
        self.scrub = scrub
        # Built-in accounts (SYSTEM, LOCAL SERVICE...) carry meaning and no lab identity.
        self.keep_user = keep_user or (lambda value: False)

    def set_identity(self, identity: Optional[Dict[str, Dict[str, str]]]) -> None:
        """identity = {"hosts": {pseudo: real}, "users": {pseudo: real}, "ips": {pseudo: real}}"""
        self.identity = {k: dict(v) for k, v in (identity or {}).items() if v}

    # ── translation helpers ───────────────────────────────────────────

    def _to_real(self, kind: str, value: Any) -> Any:
        if isinstance(value, str):
            return self.identity.get(kind, {}).get(value, value)
        return value

    def _real_to_pseudo_pairs(self) -> List[tuple]:
        pairs = []
        for kind in ("hosts", "users", "ips"):
            for pseudo, real in self.identity.get(kind, {}).items():
                if real and len(str(real)) >= 3:
                    pairs.append((str(real), pseudo))
        # longest first so "host.corp" is replaced before "host"
        return sorted(pairs, key=lambda p: len(p[0]), reverse=True)

    @staticmethod
    def _pattern(real: str) -> str:
        # Whole values only: 192.168.75.1 must not match inside 192.168.75.12.
        if IPV4_RE.fullmatch(real):
            return r"(?<![\d.])" + re.escape(real) + r"(?![\d])"
        return r"(?<![A-Za-z0-9])" + re.escape(real) + r"(?![A-Za-z0-9])"

    def _to_pseudo(self, value: Any, pairs: List[tuple]) -> Any:
        if isinstance(value, str):
            for real, pseudo in pairs:
                value = re.sub(self._pattern(real), pseudo, value, flags=re.IGNORECASE)
            return value
        if isinstance(value, dict):
            return {k: self._to_pseudo(v, pairs) for k, v in value.items()}
        if isinstance(value, list):
            return [self._to_pseudo(v, pairs) for v in value]
        return value

    def _call(self, method: str, *args, **kwargs):
        kwargs = {
            k: self._to_real(self.ARG_KINDS[k], v) if k in self.ARG_KINDS else v
            for k, v in kwargs.items()
        }
        # resolve_host_from_ip(ip) is the only positional-argument tool call
        if method == "resolve_host_from_ip" and args:
            args = (self._to_real("ips", args[0]),) + tuple(args[1:])
        result = getattr(self.inner, method)(*args, **kwargs)
        if self.register_unknown and self.identity is not None:
            if method == "resolve_host_from_ip" and isinstance(result, str):
                self._register("hosts", result)
            self._register_unknown(result)
        pairs = self._real_to_pseudo_pairs()
        if pairs:
            result = self._to_pseudo(result, pairs)
        return self.scrub(result) if self.scrub else result

    # ── pseudonyms for identities the alert did not contain (ADR-019) ──

    def _register_unknown(self, value: Any, key: Optional[str] = None) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                self._register_unknown(v, k)
        elif isinstance(value, list):
            for v in value:
                self._register_unknown(v, key)
        elif isinstance(value, str) and value:
            if key in HOST_KEYS:
                self._register("hosts", value)
            elif key in USER_KEYS:
                self._register("users", value)
            for ip in IPV4_RE.findall(value):
                self._register("ips", ip)
            if key in IP_KEYS and ":" in value:
                self._register("ips", value)  # IPv6

    @staticmethod
    def _same(kind: str, a: str, b: str) -> bool:
        a, b = a.strip().lower(), b.strip().lower()
        if kind == "hosts":
            return a.split(".")[0] == b.split(".")[0]
        if kind == "users":
            return a.rsplit("\\", 1)[-1] == b.rsplit("\\", 1)[-1]
        return a == b

    def _register(self, kind: str, real: str) -> None:
        real = real.strip()
        if not real:
            return
        group = self.identity.setdefault(kind, {})
        if real in group:  # already a pseudonym
            return
        if any(self._same(kind, real, known) for known in group.values() if isinstance(known, str)):
            return
        if kind == "ips":
            pseudo = self._next_ip(real, group)
        elif kind == "users":
            if self.keep_user(real) or len(real) < 3:
                return
            pseudo = self._next_name("benchmark-user", group)
        else:
            if len(real) < 3:
                return
            pseudo = self._next_name("benchmark-host", group)
        if pseudo:
            group[pseudo] = real

    @staticmethod
    def _next_name(base: str, group: Dict[str, str]) -> str:
        n = 2
        while f"{base}-{n}" in group:
            n += 1
        return f"{base}-{n}"

    @staticmethod
    def _next_ip(real: str, group: Dict[str, str]) -> Optional[str]:
        try:
            ip = ipaddress.ip_address(real)
        except ValueError:
            return None
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255":
            return None  # carry meaning, not lab identity
        prefix = "10.255" if (ip.is_private or ip.is_link_local) else "203.0"
        third = "0" if prefix == "10.255" else "113"
        n = 1
        while True:
            candidate = f"{prefix}.{third}.{n}" if n <= 254 else f"{prefix}.{int(third) + n // 254}.{n % 254 + 1}"
            if candidate not in group:
                return candidate
            n += 1

    # ── the client surface the agents use ──────────────────────────────

    def get_process_creation_context(self, *args, **kwargs):
        return self._call("get_process_creation_context", *args, **kwargs)

    def resolve_host_from_ip(self, *args, **kwargs):
        return self._call("resolve_host_from_ip", *args, **kwargs)

    def get_child_processes(self, *args, **kwargs):
        return self._call("get_child_processes", *args, **kwargs)

    def get_network_connections(self, *args, **kwargs):
        return self._call("get_network_connections", *args, **kwargs)

    def get_host_timeline(self, *args, **kwargs):
        return self._call("get_host_timeline", *args, **kwargs)

    def get_user_logons(self, *args, **kwargs):
        return self._call("get_user_logons", *args, **kwargs)

    def __getattr__(self, name):
        # Any other method is translated the same way; plain attributes pass through.
        attr = getattr(self.inner, name)
        if callable(attr):
            return lambda *args, **kwargs: self._call(name, *args, **kwargs)
        return attr
