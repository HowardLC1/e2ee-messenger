"""A stand-in for a psycopg connection: returns canned rows and records every query."""

import pytest


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.conn.executed.append((sql, params))
        for marker, rows in self.conn.answers.items():
            if marker in sql:
                self.rows = rows
                return
        raise AssertionError(f"unexpected query: {sql}")

    def fetchall(self):
        return list(self.rows)


class FakeConn:
    def __init__(self, answers):
        # answers: {substring of the SQL: rows to return}
        self.answers = answers
        self.executed = []
        self.closed = False

    def cursor(self):
        return FakeCursor(self)

    def close(self):
        self.closed = True


@pytest.fixture
def fake_conn():
    return FakeConn
