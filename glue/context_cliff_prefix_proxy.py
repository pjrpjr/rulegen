"""Alper Glue M* #1: <200K Context-Cliff Splitter & Canonical Cache-Prefix Proxy (stdlib-only)."""
from __future__ import annotations
import hashlib, json, re, sys
from typing import Any

VOLATILE_RE = re.compile(
    r"(?:\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b|"
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|"
    r"\brequest_id\s*[:=]\s*\S+)",
    re.IGNORECASE,
)


def estimate_tokens(text: str) -> int:
    return 0 if not text else max(len(re.findall(r"\S+", text)), (len(text.encode("utf-8")) + 3) // 4)


def canonicalize_prefix(prefix: str) -> tuple[str, list[str], str]:
    extracted = VOLATILE_RE.findall(prefix)
    stable = re.sub(r"[ \t]{2,}", " ", VOLATILE_RE.sub("", prefix)).strip()
    return stable, extracted, hashlib.sha256(stable.encode("utf-8")).hexdigest()


def _split_segment(seg: str, budget: int) -> list[str]:
    if estimate_tokens(seg) <= budget:
        return [seg]
    parts = [p for p in re.split(r"(?<=\n\n)|(?<=\n)|(?<=[.!?] )", seg) if p]
    if len(parts) <= 1:
        out, pos, step = [], 0, max(64, budget * 2)
        while pos < len(seg):
            end = min(len(seg), pos + step)
            while end > pos + 1 and estimate_tokens(seg[pos:end]) > budget:
                end = pos + max(1, (end - pos) // 2)
            out.append(seg[pos:end])
            pos = end
        return out
    out, cur, cur_tok = [], [], 0
    for part in parts:
        ptok = estimate_tokens(part)
        if ptok > budget:
            if cur:
                out.append("".join(cur)); cur, cur_tok = [], 0
            out.extend(_split_segment(part, budget))
        elif cur and cur_tok + ptok > budget:
            out.append("".join(cur)); cur, cur_tok = [part], ptok
        else:
            cur.append(part); cur_tok += ptok
    return out + (["".join(cur)] if cur else [])


def plan_cliff_safe_chunks(
    system_prefix: str, document_body: str, query: str, max_tokens: int = 180_000
) -> dict[str, Any]:
    if not (256 <= max_tokens < 200_000):
        raise ValueError("max_tokens must be in [256, 199999] to stay below the 200K cliff")
    stable_prefix, volatile_items, prefix_sha = canonicalize_prefix(system_prefix)
    suffix = f"{query}\n[volatile:{','.join(volatile_items)}]" if volatile_items else query
    body_budget = max_tokens - (estimate_tokens(stable_prefix) + estimate_tokens(suffix) + 64)
    if body_budget < 128:
        raise ValueError("Prefix + query exceeds available sub-200K chunk budget")
    chunks, offset = [], 0
    for idx, body in enumerate(_split_segment(document_body, body_budget)):
        b_len = len(body.encode("utf-8"))
        tok = estimate_tokens(stable_prefix) + estimate_tokens(body) + estimate_tokens(suffix)
        chunks.append({
            "index": idx, "prefix": stable_prefix, "prefix_sha256": prefix_sha,
            "body": body, "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
            "suffix": suffix, "byte_start": offset, "byte_end": offset + b_len, "total_tokens": tok,
        })
        offset += b_len
    return {
        "prefix_sha256": prefix_sha, "volatile_relocated": volatile_items, "max_tokens_cap": max_tokens,
        "original_tokens": estimate_tokens(system_prefix + document_body + query),
        "chunk_count": len(chunks), "total_body_bytes": offset, "chunks": chunks,
    }


def reconstruct_body(chunks: list[dict[str, Any]]) -> str:
    return "".join(c["body"] for c in sorted(chunks, key=lambda item: item["index"]))


def map_reduce_merge(partials: list[str], delimiter: str = "\n\n") -> dict[str, Any]:
    merged = delimiter.join(p.strip() for p in partials if p.strip())
    return {"part_count": len(partials), "merged": merged, "sha256": hashlib.sha256(merged.encode("utf-8")).hexdigest()}


if __name__ == "__main__":
    d = json.loads(sys.stdin.read())
    r = plan_cliff_safe_chunks(d["system_prefix"], d["document_body"], d.get("query", ""), d.get("max_tokens", 180_000))
    print(json.dumps({k: v for k, v in r.items() if k != "chunks"} | {"chunk_tokens": [c["total_tokens"] for c in r["chunks"]]}))
