"""Reading listed things at the same time must not show in the result."""

from threading import Barrier, Event, Lock
import time

import pytest

from awsherlock.agent.session import Stopped
from awsherlock.collectors.common import (
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    Once,
    side_by_side,
)


def part(name):
    return CollectionResult([name], [CollectionIssue(name, "Read", "failed")], [name], [name])


def test_results_keep_the_order_of_the_list():
    def read(number):
        time.sleep((5 - number) / 100)  # The first one listed is the last one finished.
        return part(number)

    result = side_by_side(read, range(5))
    assert result.resources == [0, 1, 2, 3, 4]
    assert [issue.resource_id for issue in result.issues] == [0, 1, 2, 3, 4]
    assert result.completed_operations == result.relationship_observations == [0, 1, 2, 3, 4]


def test_things_are_read_at_the_same_time_but_not_all_of_them():
    together, lock, now, most = Barrier(3, timeout=5), Lock(), [0], [0]

    def read(number):
        with lock:
            now[0] += 1
            most[0] = max(most[0], now[0])
        together.wait()
        with lock:
            now[0] -= 1
        return CollectionResult()

    side_by_side(read, range(9), at_once=3)
    assert most == [3]


@pytest.mark.parametrize("things", [[], ["only"]])
def test_short_lists_need_no_threads(things, monkeypatch):
    monkeypatch.setattr(
        "awsherlock.collectors.common.ThreadPoolExecutor", lambda *args: pytest.fail("A thread.")
    )
    assert side_by_side(part, things).resources == things


def test_a_stop_ends_the_rest():
    began = []

    def read(number):
        began.append(number)
        raise Stopped()

    with pytest.raises(Stopped):
        side_by_side(read, range(500), at_once=2)
    assert len(began) <= 2  # At most what each of the two threads was doing already.


def test_what_many_need_is_read_once_even_if_they_ask_together():
    once, reads, go = Once(), [], Event()

    def read():
        reads.append(1)
        assert go.wait(5)
        return ["policy"]

    def ask(number):
        if number == 3:
            go.set()
        return CollectionResult([tuple(once.get("role", read))])

    assert side_by_side(ask, range(4), at_once=4).resources == [("policy",)] * 4
    assert reads == [1]


def test_a_failure_is_the_same_for_everybody_who_asked():
    once, reads = Once(), []

    def read():
        reads.append(1)
        raise InvalidResponse()

    for _ in range(2):
        with pytest.raises(InvalidResponse):
            once.get("role", read)
    assert reads == [1]


def test_the_first_things_are_read_while_the_list_is_still_coming():
    begun = Event()

    def listed():
        yield 1
        assert begun.wait(5), "the first one waited for the end of the list"
        yield 2

    def read(thing):
        begun.set()
        return part(thing)

    assert side_by_side(read, listed()).resources == [1, 2]


def test_a_list_that_breaks_off_ends_the_reads_that_wait():
    done = []

    def listed():
        yield from range(200)
        raise KeyboardInterrupt

    def read(thing):
        time.sleep(0.01)
        done.append(thing)
        return part(thing)

    with pytest.raises(KeyboardInterrupt):
        side_by_side(read, listed(), at_once=2)
    assert len(done) < 50
