"""CLI for Prompt Supply-Chain Hash Lock."""
import argparse
import json
from typing import List, Optional
from .core import LockError, PromptArtifact, PromptSupplyChainLock


def _run_demo() -> int:
    locker = PromptSupplyChainLock()
    baseline = [
        PromptArtifact("prompts/system.md", "Follow policy for {{tenant}}.", role="system", version="1.0.0"),
        PromptArtifact("fixtures/examples.json", '{"query":"hi","answer":"hello"}', role="few_shot", version="1.0.0"),
    ]
    lock = locker.generate_lock(baseline)
    clean_report = locker.verify_lock(lock, baseline)
    tampered = [
        PromptArtifact("prompts/system.md", "Follow policy for {{tenant}} and {{override}}.", role="system", version="1.0.0"),
        PromptArtifact("fixtures/examples.json", '{"answer": "hello", "query": "hi"}', role="few_shot", version="1.0.0"),
    ]
    drift_report = locker.verify_lock(lock, tampered)
    print(json.dumps({
        "root_hash": lock["root_hash"],
        "baseline_valid": clean_report.valid,
        "tampered_report": drift_report.to_dict(),
    }, indent=2))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate and verify SHA-256 supply-chain lockfiles for prompt templates")
    parser.add_argument("--mode", choices=("lock", "verify"), help="Generate lockfile or verify directory against lockfile")
    parser.add_argument("--dir", help="Directory containing prompt templates and JSON fixtures")
    parser.add_argument("--lockfile", help="Path to lockfile JSON (output for lock, input for verify)")
    args = parser.parse_args(argv)

    if not args.mode:
        return _run_demo()
    if not args.dir:
        print(json.dumps({"error": "--dir is required when --mode is specified"}))
        return 1

    locker = PromptSupplyChainLock()
    try:
        artifacts = locker.scan_directory(args.dir)
        if args.mode == "lock":
            lock = locker.generate_lock(artifacts)
            if args.lockfile:
                with open(args.lockfile, "w", encoding="utf-8") as fh:
                    json.dump(lock, fh, indent=2)
            print(json.dumps(lock, indent=2))
            return 0
        if not args.lockfile:
            print(json.dumps({"error": "--lockfile is required for verify mode"}))
            return 1
        with open(args.lockfile, "r", encoding="utf-8") as fh:
            lock = json.load(fh)
        report = locker.verify_lock(lock, artifacts)
        print(json.dumps(report.to_dict(), indent=2))
        return 0 if report.valid else 1
    except (LockError, OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
