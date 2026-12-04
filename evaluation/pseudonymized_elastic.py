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
"""
import re
from typing import Any, Dict, List, Optional


class PseudonymizedElasticClient:
    ARG_KINDS = {"host_name": "hosts", "user_name": "users", "ip": "ips",
                 "source_ip": "ips", "destination_ip": "ips"}

    def __init__(self, inner):
        self.inner = inner
        self.identity: Dict[str, Dict[str, str]] = {}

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

    def _to_pseudo(self, value: Any, pairs: List[tuple]) -> Any:
        if isinstance(value, str):
            for real, pseudo in pairs:
                value = re.sub(re.escape(real), pseudo, value, flags=re.IGNORECASE)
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
        pairs = self._real_to_pseudo_pairs()
        return self._to_pseudo(result, pairs) if pairs else result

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
