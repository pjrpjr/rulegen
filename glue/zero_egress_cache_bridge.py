"""Alper Glue M* #2: Zero-Egress Bandwidth-Alliance URL Rewriter & Sticky TTL Cache Router (stdlib-only)."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from typing import Any
from urllib.parse import urlparse

S3_HTTP_RE = re.compile(r"^([a-z0-9.-]+)\.s3(?:[.-]([a-z]{2}-[a-z]+-\d))?\.amazonaws\.com$")
GCS_HOST = "storage.googleapis.com"
AZURE_RE = re.compile(r"^([a-z0-9]+)\.blob\.core\.windows\.net$")


def residency_compatible(req: str, actual: str) -> bool:
    return req == actual or req == "GLOBAL"


def _infer_residency(region: str | None) -> str:
    r = (region or "").lower()
    if r.startswith(("us-", "ca-")):
        return "US"
    if r.startswith("eu-"):
        return "EU"
    return "APAC" if r.startswith("ap-") else "GLOBAL"


def rewrite_zero_egress_url(
    url: str,
    target_residency: str,
    route_mode: str = "r2_bandwidth_alliance",
    r2_host: str = "r2.edge.zero-egress.internal",
    vpce_host: str = "bucket.vpce.s3.us-east-1.vpce.amazonaws.com",
) -> dict[str, Any]:
    """Rewrite public cloud object egress URLs to $0/GB Bandwidth Alliance or VPC Gateway endpoints."""
    parsed = urlparse(url)
    bucket, key, src_res, base_rate = "", parsed.path.lstrip("/"), "GLOBAL", 90_000
    if parsed.scheme == "s3":
        bucket, base_rate = parsed.netloc, 45_000
    elif m := S3_HTTP_RE.match(parsed.netloc):
        bucket, src_res, base_rate = m.group(1), _infer_residency(m.group(2)), 90_000
    elif parsed.netloc == GCS_HOST and "/" in key:
        bucket, key, base_rate = *key.split("/", 1), 120_000
    elif m := AZURE_RE.match(parsed.netloc):
        bucket, base_rate = m.group(1), 87_000
    else:
        raise ValueError(f"Unsupported public egress URL: {url}")
    if not residency_compatible(src_res, target_residency):
        raise ValueError(f"Residency violation: source={src_res} cannot route to target={target_residency}")
    host = vpce_host if route_mode == "vpc_gateway_endpoint" else r2_host
    return {
        "original_url": url, "rewritten_url": f"https://{host}/{bucket}/{key}", "bucket": bucket, "key": key,
        "residency": target_residency, "route_mode": route_mode,
        "baseline_microusd_per_gb": base_rate, "optimized_microusd_per_gb": 0,
    }


class StickyCacheRouter:
    """Deterministic prefix-hash sticky router preserving Dyn.lean 5m/1h prompt-cache TTL windows."""

    def __init__(self, endpoints: list[str], ttl_seconds: int = 300) -> None:
        if not endpoints or ttl_seconds <= 0:
            raise ValueError("endpoints must be non-empty and ttl_seconds > 0")
        self.endpoints, self.ttl_seconds, self._last_seen = list(endpoints), ttl_seconds, {}

    def route(self, prefix_sha256: str, residency: str = "US", now: float | None = None) -> dict[str, Any]:
        ts = time.monotonic() if now is None else float(now)
        key = f"{residency}:{prefix_sha256}"
        slot = int.from_bytes(hashlib.sha256(key.encode("utf-8")).digest()[:8], "big") % len(self.endpoints)
        prev = self._last_seen.get(key)
        cache_hit = prev is not None and (ts - prev) <= self.ttl_seconds
        self._last_seen[key] = ts
        return {
            "endpoint": self.endpoints[slot], "residency": residency, "prefix_sha256": prefix_sha256,
            "cache_hit": cache_hit, "cache_state": f"warm_{self.ttl_seconds}s", "ttl_seconds": self.ttl_seconds,
        }

    def schedule_burst(self, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Group requests by (residency, prefix_sha256) so bursts maximize hits inside TTL."""
        return sorted(requests, key=lambda r: (r.get("residency", "US"), r["prefix_sha256"]))


if __name__ == "__main__":
    p = json.loads(sys.stdin.read())
    print(json.dumps(rewrite_zero_egress_url(p["url"], p.get("residency", "US"), p.get("route_mode", "r2_bandwidth_alliance"))))
