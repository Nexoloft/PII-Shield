"""Command-line interface for PII-Shield."""

import argparse
import json
import sys

from .config import load_config
from .redactor import Redactor
from .scanner import scan_directory


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan and redact PII/secrets in text.")
    parser.add_argument("--text", help="Raw input text to process.")
    parser.add_argument("--file", help="Read input text from a file path.")
    parser.add_argument("--scan-dir", help="Recursively scan a directory for sensitive data.")
    parser.add_argument("--config", help="Path to a JSON config file.")
    parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=None,
        help="Shannon entropy threshold for generic secret detection.",
    )
    parser.add_argument(
        "--include",
        action="append",
        default=[],
        help="Include glob for --scan-dir (repeatable).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Exclude glob for --scan-dir (repeatable).",
    )
    parser.add_argument(
        "--max-file-size-bytes",
        type=int,
        default=None,
        help="Maximum file size scanned by --scan-dir.",
    )
    parser.add_argument(
        "--fail-on-detection",
        action="store_true",
        help="Exit with non-zero status if any detections are found.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def _read_input(args: argparse.Namespace) -> str:
    if args.text:
        return args.text
    if args.file:
        with open(args.file, "r", encoding="utf-8") as handle:
            return handle.read()
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise ValueError("Provide --text, --file, or pipe input via stdin.")


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()
    config = load_config(args.config)
    entropy_threshold = args.entropy_threshold if args.entropy_threshold is not None else config.entropy_threshold
    redactor = Redactor(entropy_threshold=entropy_threshold)

    if args.scan_dir:
        include_globs = args.include or config.include_globs
        exclude_globs = args.exclude or config.exclude_globs
        max_file_size_bytes = (
            args.max_file_size_bytes if args.max_file_size_bytes is not None else config.max_file_size_bytes
        )
        findings = scan_directory(
            directory=args.scan_dir,
            redactor=redactor,
            include_globs=include_globs,
            exclude_globs=exclude_globs,
            max_file_size_bytes=max_file_size_bytes,
        )
        total_detections = sum(len(item.result.detections) for item in findings)
        if args.json:
            print(
                json.dumps(
                    {
                        "files_with_detections": len(findings),
                        "total_detections": total_detections,
                        "findings": [
                            {
                                "path": item.path,
                                "detections": [
                                    {
                                        "start": d.start,
                                        "end": d.end,
                                        "label": d.label,
                                        "value": d.value,
                                        "score": d.score,
                                    }
                                    for d in item.result.detections
                                ],
                            }
                            for item in findings
                        ],
                    },
                    indent=2,
                )
            )
        else:
            print(f"Scanned directory: {args.scan_dir}")
            print(f"Files with detections: {len(findings)}")
            print(f"Total detections: {total_detections}")
            for item in findings:
                print(f"\n{item.path}")
                for detection in item.result.detections:
                    score_note = f" (entropy={detection.score})" if detection.score is not None else ""
                    print(f"- {detection.label}: {detection.value}{score_note}")
        if args.fail_on_detection and total_detections > 0:
            raise SystemExit(1)
        return

    try:
        payload = _read_input(args)
    except ValueError as exc:
        parser.error(str(exc))
        return

    result = redactor.scrub(payload)
    if args.json:
        print(
            json.dumps(
                {
                    "redacted_text": result.redacted_text,
                    "detections": [
                        {
                            "start": d.start,
                            "end": d.end,
                            "label": d.label,
                            "value": d.value,
                            "score": d.score,
                        }
                        for d in result.detections
                    ],
                },
                indent=2,
            )
        )
        return

    print(result.redacted_text)
    if result.detections:
        print("\nDetections:")
        for d in result.detections:
            score_note = f" (entropy={d.score})" if d.score is not None else ""
            print(f"- {d.label}: {d.value}{score_note}")
    if args.fail_on_detection and result.detections:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
