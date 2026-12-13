import argparse
import sys
import logging
from src.validator import SigmaValidator
from src.engine import DetectionEngine

def main():
    parser = argparse.ArgumentParser(description='Sigma Sentinel CLI')
    subparsers = parser.add_subparsers(dest='command')

    # Validate command
    val_parser = subparsers.add_parser('validate', help='Validate Sigma rules')
    val_parser.add_argument('--path', required=True, help='Path to rule file or directory')

    # Test command
    test_parser = subparsers.add_parser('test', help='Test rule against logs')
    test_parser.add_argument('--rule', required=True, help='Path to Sigma rule')
    test_parser.add_argument('--logs', required=True, help='Path to JSON logs')

    args = parser.parse_args()

    if args.command == 'validate':
        validator = SigmaValidator()
        results = validator.validate_path(args.path)
        for r in results:
            print(f"[{'PASS' if r['valid'] else 'FAIL'}] {r['file']}: {r.get('error', '')}")
        if any(not r['valid'] for r in results): sys.exit(1)

    elif args.command == 'test':
        engine = DetectionEngine()
        matches = engine.run_simulation(args.rule, args.logs)
        print(f"Found {len(matches)} matches.")
        for m in matches:
            print(f"Match found: {m}")

if __name__ == '__main__':
    main()