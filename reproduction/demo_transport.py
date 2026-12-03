"""Measure loopback TCP connections used to reproduce the compact demonstrator's SQL report."""
import argparse
from http.client import HTTPConnection
import json
from pathlib import Path
import platform
import sys
from unittest.mock import patch


def measure(checkout, runs):
    sys.path.insert(0, str(checkout))
    from p1.demo import sql_example

    expected = json.loads((checkout / 'examples/sql.json').read_bytes())
    connect = HTTPConnection.connect
    results = []
    for _ in range(runs):
        row = {'successful_connections': 0, 'connect_timeouts': 0}

        def observe(client):
            if client.host != '127.0.0.1':
                raise ValueError(f'Unexpected demonstrator host {client.host}')
            try:
                connect(client)
            except TimeoutError:
                row['connect_timeouts'] += 1
                raise
            row['successful_connections'] += 1

        with patch.object(HTTPConnection, 'connect', observe):
            try:
                row['matches_reference'] = sql_example() == expected
            except TimeoutError:
                if not row['connect_timeouts']:
                    raise
                row['matches_reference'] = False
        results.append(row)
    return {'python': platform.python_version(), 'system': platform.system(), 'runs': results}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--checkout', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--runs', type=int, default=8)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error('Choose at least one run')
    result = measure(args.checkout.resolve(), args.runs)
    print(json.dumps(result, indent=2))
    sys.exit(0 if all(row['matches_reference'] for row in result['runs']) else 1)
