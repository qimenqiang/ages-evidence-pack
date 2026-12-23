#!/usr/bin/env python3
"""pack-tool.py — build + adapt 二合一（含 A1-a / A2 回填）"""
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
except ImportError:
    print("pip install cryptography", file=sys.stderr)
    sys.exit(1)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_json(path: Path):
    with open(path) as f:
        return json.load(f)


def write_json(path: Path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


# ============ A1-a: manifest.harness_versions 回填 ============

def normalize_manifest(pack: Path) -> bool:
    """从 ledger 的 covered surfaces 回填 manifest.harness_versions。
    规则：缺字段补字段，缺 key 补 key；已有 key 与 ledger 冲突时保留 manifest 现值
    （E2 才有红测空间）。返回 True 表示文件被重写。
    """
    manifest_path = pack / "manifest.json"
    ledger_path = pack / "coverage-ledger.json"
    manifest = read_json(manifest_path)
    ledger = read_json(ledger_path)

    if not isinstance(manifest.get("harness_versions"), dict):
        manifest["harness_versions"] = {}

    changed = False
    for s in ledger.get("surfaces", []):
        if s.get("status") != "covered":
            continue
        harness = s.get("harness")
        version = s.get("ruleset_version")
        if not harness or not version:
            continue
        if harness not in manifest["harness_versions"]:
            manifest["harness_versions"][harness] = version
            changed = True

    if changed:
        write_json(manifest_path, manifest)
    return changed


# ============ A2: custody 占位符回填 ============

def normalize_custody(pack: Path) -> bool:
    """对 reject/accept 行的 evidence_hash_at_time，占位符或空 → 按 finding_id
    查 findings[].evidence_ref，计算并回填。run_harness 行不动。
    """
    custody_path = pack / "chain-of-custody.jsonl"
    findings_path = pack / "findings.json"
    if not custody_path.exists():
        return False

    findings = read_json(findings_path)
    finding_by_id = {f["id"]: f for f in findings}

    lines = custody_path.read_text().strip().split("\n")
    new_lines = []
    changed = False

    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        entry = json.loads(line)
        action = entry.get("action", "")
        if action in ("reject_finding", "accept_finding"):
            hash_at_time = entry.get("evidence_hash_at_time", "")
            needs_fill = (not hash_at_time) or hash_at_time.startswith("PLACEHOLDER")
            if needs_fill:
                fid = entry.get("finding_id", "")
                f = finding_by_id.get(fid)
                if not f:
                    # 可选 warning：填不了，verify 阶段会以 exit 4 兜住
                    print(f"⚠️  custody line {idx}: unknown finding_id {fid!r}, "
                          f"evidence_hash_at_time left as-is", file=sys.stderr)
                elif not f.get("evidence_ref"):
                    print(f"⚠️  custody line {idx}: finding {fid!r} has no evidence_ref, "
                          f"evidence_hash_at_time left as-is", file=sys.stderr)
                else:
                    ref_path = pack / "evidence" / f["evidence_ref"]
                    if ref_path.exists():
                        entry["evidence_hash_at_time"] = sha256_file(ref_path)
                        changed = True
                    else:
                        print(f"⚠️  custody line {idx}: evidence file "
                              f"{f['evidence_ref']!r} missing", file=sys.stderr)
        new_lines.append(json.dumps(entry, ensure_ascii=False))

    if changed:
        custody_path.write_text("\n".join(new_lines) + "\n")
    return changed


# ============ build 子命令 ============

def cmd_build(pack: Path, priv_hex: str):
    # Step 0: A1-a 回填 manifest（在算 attestation 之前）
    normalize_manifest(pack)

    # Step 1: 填 findings.evidence_hash
    findings_path = pack / "findings.json"
    findings = read_json(findings_path)
    for finding in findings:
        ref = finding.get("evidence_ref")
        if ref:
            ref_path = pack / "evidence" / ref
            if ref_path.exists():
                finding["evidence_hash"] = sha256_file(ref_path)
    write_json(findings_path, findings)

    # Step 2: A2 回填 custody（此时 findings 已就绪）
    normalize_custody(pack)

    # Step 3: attestation（所有核心文件已规范化）
    attestation = {
        "manifest_hash":         sha256_file(pack / "manifest.json"),
        "findings_hash":         sha256_file(findings_path),
        "coverage_ledger_hash":  sha256_file(pack / "coverage-ledger.json"),
        "chain_of_custody_hash": sha256_file(pack / "chain-of-custody.jsonl"),
        "signed_at":             now_iso(),
    }
    att_path = pack / "attestation.json"
    write_json(att_path, attestation)

    # Step 4: 签名
    private_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    sig = private_key.sign(att_path.read_bytes())
    (pack / "signature.bin").write_bytes(sig)

    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    (pack / "public-key.hex").write_text(pub_bytes.hex())

    print(f"✅ attestation: {att_path}")
    print(f"✅ signature:   {len(sig)} bytes")
    print(f"✅ public key:  {pub_bytes.hex()[:16]}...")


# ============ adapt 子命令 ============

def dig(obj, dotted: str):
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def cmd_adapt(harness_json: Path, pack: Path, snapshot_hash: str,
              harness_name: str, config_path: Path):
    cfg = read_json(config_path)
    results = dig(read_json(harness_json), cfg["extract"]["results_path"]) or []

    evidence_dir = pack / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    evidence_name = cfg["evidence_name"]
    (evidence_dir / evidence_name).write_bytes(harness_json.read_bytes())

    findings = []
    for i, r in enumerate(results, start=1):
        sev = dig(r, cfg["extract"]["severity_field"]) or "unknown"
        if cfg["extract"].get("severity_transform") == "lower":
            sev = sev.lower()
        findings.append({
            "id":            f"f-{i:04d}",
            "status":        "confirmed",
            "path":          dig(r, cfg["extract"]["path_field"]) or "",
            "line":          dig(r, cfg["extract"]["line_field"]) or 0,
            "severity":      sev,
            "title":         dig(r, cfg["extract"]["title_field"]) or "",
            "evidence_ref":  evidence_name,
            "evidence_hash": "",
        })
    write_json(pack / "findings.json", findings)

    manifest = {
        "schema_version":   "1.0",
        "snapshot_hash":    snapshot_hash,
        "signer":           f"{harness_name}-adapter@local",
        "harness":          [harness_name],
        "harness_versions": {harness_name: cfg["ruleset_version"]},
        "generated_at":     now_iso(),
        "pack_version":     "1.0.0",
    }
    write_json(pack / "manifest.json", manifest)

    surface = cfg["surface"]
    ledger = {
        "schema_version": "1.0",
        "surfaces": [{
            "id":              surface["id"],
            "category":        surface["category"],
            "harness":         harness_name,
            "output_file":     evidence_name,
            "status":          "covered",
            "ruleset_version": cfg["ruleset_version"],
        }],
        "summary": {"total": 1, "covered": 1, "unaudited": 0, "coverage_percent": 100},
    }
    write_json(pack / "coverage-ledger.json", ledger)

    custody_line = {
        "timestamp":       now_iso(),
        "actor":           f"{harness_name}-adapter@local",
        "action":          "run_harness",
        "harness":         harness_name,
        "harness_version": cfg["ruleset_version"],
        "input_hash":      snapshot_hash,
        "output_hash":     sha256_file(evidence_dir / evidence_name),
    }
    (pack / "chain-of-custody.jsonl").write_text(json.dumps(custody_line) + "\n")

    print(f"✅ pack:     {pack}")
    print(f"   findings: {len(findings)}")
    print(f"   evidence: {evidence_name}")


def main():
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        sys.exit(1)
    cmd = sys.argv[1]
    if cmd == "build":
        if len(sys.argv) != 4:
            print("build needs <pack> <priv-hex>", file=sys.stderr)
            sys.exit(1)
        cmd_build(Path(sys.argv[2]), sys.argv[3])
    elif cmd == "adapt":
        if len(sys.argv) != 7:
            print("adapt needs <harness-json> <pack> <snapshot-hash> <harness-name> <config.json>",
                  file=sys.stderr)
            sys.exit(1)
        cmd_adapt(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4],
                  sys.argv[5], Path(sys.argv[6]))
    else:
        print(f"unknown command: {cmd}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
