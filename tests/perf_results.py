"""Collects timings from test_performance.py for the end-of-run summary table."""

import statistics

_results = {}


def record(operation, timings):
    _results[operation] = timings


def summary_lines():
    if not _results:
        return []
    width = max(len(name) for name in _results)
    header = f'{"Operation":<{width}}  {"n":>4}  {"avg ms":>7}  {"p95 ms":>7}  {"max ms":>7}'
    lines = [header, '-' * len(header)]
    for name, t in _results.items():
        p95 = statistics.quantiles(t, n=20)[18]
        lines.append(f'{name:<{width}}  {len(t):>4}  {statistics.mean(t):>7.2f}  '
                     f'{p95:>7.2f}  {max(t):>7.2f}')
    return lines
