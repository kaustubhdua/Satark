from firstlight_investigation_worker import drain


class Stub:
    def __init__(self, results):
        self.results = list(results)

    def run_once(self):
        item = self.results.pop(0) if self.results else {"status": "idle"}
        if isinstance(item, Exception):
            raise item
        return item


def test_drain_stops_when_the_queue_is_empty():
    summary = drain(Stub([{"status": "completed"}, {"status": "failed"}, {"status": "completed"}]), 60)
    assert summary == {"status": "drained", "completed": 2, "failed": 1, "lost_lease": 0, "errors": 0}


def test_drain_respects_its_time_budget():
    ticks = iter(range(0, 1000, 10))
    summary = drain(Stub([{"status": "completed"}] * 100), 25, clock=lambda: next(ticks))
    assert summary["status"] == "time_budget_reached" and summary["completed"] <= 3


def test_drain_gives_up_after_repeated_errors_without_details():
    summary = drain(Stub([RuntimeError("postgresql://user:secret@host/db")] * 5), 60)
    assert summary["errors"] == 3 and "secret" not in str(summary)
