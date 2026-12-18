"""Performance — server response times for core feedback operations

Each test times repeated requests through the Flask test client (in-process,
so this measures application + database time, not network latency) and
checks the average and 95th-percentile times against a budget.

Results are also printed as a table at the end of every pytest run
(see pytest_terminal_summary in conftest.py).

Run only these tests:      pytest -m performance
Skip them:                 pytest -m "not performance"
"""

import itertools
import statistics
import time

import pytest

from tests import perf_results
from tests.conftest import register_and_login, create_issue

pytestmark = pytest.mark.performance

ITERATIONS = 50        # timed requests per operation
WARMUP = 3             # untimed requests first (template compilation, caches)
SEED_ISSUES = 50       # records on the dashboard during retrieval tests

AVG_BUDGET_MS = 50     # average response time per operation
P95_BUDGET_MS = 150    # 95% of requests must be at least this fast

SEVERITIES = itertools.cycle(['Low', 'Medium', 'High'])
STATUSES = itertools.cycle(['Open', 'In Progress', 'Closed'])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def measure(request_fn, expected_status, iterations=ITERATIONS):
    """Call request_fn repeatedly; return response times in milliseconds."""
    for _ in range(WARMUP):
        request_fn()
    timings = []
    for _ in range(iterations):
        start = time.perf_counter()
        resp = request_fn()
        timings.append((time.perf_counter() - start) * 1000)
        assert resp.status_code == expected_status
    return timings


def p95(timings):
    return statistics.quantiles(timings, n=20)[18]


def check_budget(operation, timings):
    """Record the timings for the summary table and assert the budgets."""
    perf_results.record(operation, timings)
    avg = statistics.mean(timings)
    assert avg < AVG_BUDGET_MS, f'{operation}: average {avg:.1f} ms exceeds {AVG_BUDGET_MS} ms'
    assert p95(timings) < P95_BUDGET_MS, \
        f'{operation}: p95 {p95(timings):.1f} ms exceeds {P95_BUDGET_MS} ms'


def seed(client, count=SEED_ISSUES):
    register_and_login(client)
    for i in range(count):
        create_issue(client, title=f'Seed issue {i}', description='Seeded for timing',
                     severity=next(SEVERITIES), status=next(STATUSES))


def submit(client):
    return create_issue(client, title='Perf submission', description='Timing test',
                        severity=next(SEVERITIES))


def update_status(client, issue_id=1):
    return client.post(f'/issues/{issue_id}/edit', data={
        'title': 'Seed issue 0', 'description': 'Seeded for timing',
        'severity': 'Low', 'status': next(STATUSES),
    })


def edit_record(client, issue_id=1):
    return client.post(f'/issues/{issue_id}/edit', data={
        'title': f'Edited title {time.perf_counter_ns()}',
        'description': 'Edited description with more detail about the client concern.',
        'severity': next(SEVERITIES), 'status': next(STATUSES),
    })


# ---------------------------------------------------------------------------
# Per-operation response times
# ---------------------------------------------------------------------------

class TestOperationResponseTimes:

    def test_feedback_submission_response_time(self, client):
        register_and_login(client)
        timings = measure(lambda: submit(client), expected_status=302)
        check_budget('Feedback submission (POST /issues/new)', timings)

    def test_feedback_retrieval_dashboard_response_time(self, client):
        seed(client)
        timings = measure(lambda: client.get('/dashboard'), expected_status=200)
        check_budget(f'Feedback retrieval: dashboard, {SEED_ISSUES} records (GET /dashboard)',
                     timings)

    def test_feedback_retrieval_filtered_response_time(self, client):
        seed(client)
        timings = measure(lambda: client.get('/dashboard?severity=High&status=Open'),
                          expected_status=200)
        check_budget('Feedback retrieval: filtered (GET /dashboard?...)', timings)

    def test_feedback_retrieval_detail_response_time(self, client):
        seed(client)
        timings = measure(lambda: client.get('/issues/1'), expected_status=200)
        check_budget('Feedback retrieval: single record (GET /issues/<id>)', timings)

    def test_status_update_response_time(self, client):
        seed(client)
        timings = measure(lambda: update_status(client), expected_status=302)
        check_budget('Status update (POST /issues/<id>/edit)', timings)

    def test_feedback_record_edit_response_time(self, client):
        seed(client)
        timings = measure(lambda: edit_record(client), expected_status=302)
        check_budget('Feedback record edit (POST /issues/<id>/edit)', timings)


# ---------------------------------------------------------------------------
# Average across all operations
# ---------------------------------------------------------------------------

class TestAverageResponseTime:

    def test_average_response_time_across_operations(self, client):
        """Mixed workload: each operation in turn, as a user session would."""
        seed(client)
        operations = itertools.cycle([
            (lambda: submit(client), 302),
            (lambda: client.get('/dashboard'), 200),
            (lambda: client.get('/issues/1'), 200),
            (lambda: update_status(client), 302),
            (lambda: edit_record(client), 302),
        ])

        # Status codes differ per operation, so this loop checks each one itself.
        for _ in range(WARMUP):
            fn, _ = next(operations)
            fn()
        timings = []
        for _ in range(ITERATIONS * 2):
            fn, expected = next(operations)
            start = time.perf_counter()
            resp = fn()
            timings.append((time.perf_counter() - start) * 1000)
            assert resp.status_code == expected

        check_budget('Average across all operations (mixed workload)', timings)
