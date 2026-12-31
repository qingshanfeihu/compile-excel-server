"""Gateway state: single test-environment lease (fencing token), task records, and init challenges; flock for the test environment lock.

Test environment lock `<state>/bed.lock`:
- During test execution, the lock fd is inherited by the executor process group (pass_fds), held while pytest lives, and released by the kernel on exit;
- Probes and init take the same lock non-blockingly inside the gateway process and report busy if held;
- No pid file and no unlink: InfoTest run.lock races came from writing a pid and deleting the lock file.

The lease tracks logical ownership of this test environment with a TTL and renewal; state-changing calls must pass the current lease_id and token.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import secrets
import sqlite3
import time
import subprocess
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, Iterator

_REQUEST_SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
 request_id TEXT PRIMARY KEY, holder TEXT NOT NULL, xlsx_sha256 TEXT NOT NULL,
 not_after REAL NOT NULL, received_at REAL NOT NULL, state TEXT NOT NULL,
 reply TEXT, task_id TEXT, module TEXT, stage TEXT, reached_device INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS request_events (
 event_id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL, state TEXT NOT NULL,
 event_at REAL NOT NULL, task_id TEXT, stage TEXT, reached_device INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS request_meta (name TEXT PRIMARY KEY, value REAL NOT NULL);
CREATE TABLE IF NOT EXISTS request_tombstones (
 request_id TEXT PRIMARY KEY, not_after REAL NOT NULL
);
"""

_SCHEMA = _REQUEST_SCHEMA + """
CREATE TABLE IF NOT EXISTS lease (
    bed        TEXT PRIMARY KEY,
    lease_id   TEXT NOT NULL,
    holder     TEXT NOT NULL,
    token      INTEGER NOT NULL,
    acquired_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    released   INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tasks (
    task_id    TEXT PRIMARY KEY,
    request_id TEXT,
    lease_id   TEXT NOT NULL,
    token      INTEGER NOT NULL,
    holder     TEXT NOT NULL,
    module     TEXT NOT NULL,
    autoid     TEXT NOT NULL,
    build      TEXT NOT NULL,
    case_ids   TEXT NOT NULL,
    xlsx_sha256 TEXT NOT NULL,
    staging_dir TEXT NOT NULL,
    deliver_epoch REAL NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS managed_execution (
    task_id TEXT PRIMARY KEY,
    request_id TEXT UNIQUE NOT NULL,
    workbook TEXT NOT NULL,
    contract TEXT NOT NULL,
    requirements TEXT NOT NULL,
    started INTEGER NOT NULL DEFAULT 0,
    receipt TEXT
);
CREATE TABLE IF NOT EXISTS managed_steps (
    task_id TEXT NOT NULL,
    physical_row INTEGER NOT NULL,
    phase TEXT NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY(task_id,physical_row,phase)
);
CREATE TABLE IF NOT EXISTS init_challenges (
    code_hash  TEXT PRIMARY KEY,
    holder     TEXT NOT NULL,
    lease_id   TEXT NOT NULL,
    plan_json  TEXT NOT NULL,
    expires_at REAL NOT NULL,
    used       INTEGER NOT NULL DEFAULT 0
);
"""

BED = "bed"


def _clock_epoch():
    """OS boot identity makes persisted monotonic deadlines unusable after a reboot."""
    try:
        return Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    except OSError:
        try:
            return subprocess.check_output(['sysctl', '-n', 'kern.bootsessionuuid'], stderr=subprocess.DEVNULL, timeout=2).decode().strip() or secrets.token_hex(32)
        except (OSError, subprocess.SubprocessError):
            return secrets.token_hex(32)  # Fail closed across processes on unsupported systems.


_CLOCK_EPOCH = _clock_epoch()


class LeaseError(RuntimeError):
    """Lease is invalid: missing, expired, held by someone else, or stale token. Message is in English for models."""


class JournalError(RuntimeError):
    """The independent request history is unavailable; never manufacture absence."""


class StateStore:
    def __init__(self, state_dir: Path, lease_ttl_s: int = 1800):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self.lock_path = self.dir / "bed.lock"
        self.db_path = self.dir / "state.db"
        self.lease_ttl_s = lease_ttl_s
        self.clock_epoch = _CLOCK_EPOCH
        with self._conn() as conn:
            conn.executescript('BEGIN IMMEDIATE;\n' + _SCHEMA)
            conn.execute("INSERT OR IGNORE INTO request_meta(name,value) VALUES('journal_since',?)", (time.time(),))
            conn.execute("INSERT OR IGNORE INTO request_meta(name,value) VALUES('journal_id',?)", ('journal-' + secrets.token_hex(16),))
            if 'request_id' not in {r[1] for r in conn.execute('PRAGMA table_info(tasks)')}:
                conn.execute('ALTER TABLE tasks ADD COLUMN request_id TEXT')
            if 'module' not in {r[1] for r in conn.execute('PRAGMA table_info(requests)')}:
                conn.execute('ALTER TABLE requests ADD COLUMN module TEXT')
                conn.execute('UPDATE requests SET module=(SELECT module FROM tasks WHERE tasks.task_id=requests.task_id)')
            columns = {row[1] for row in conn.execute('PRAGMA table_info(lease)')}
            for name, kind in [('monotonic_deadline', 'REAL'), ('clock_epoch', 'TEXT')]:
                if name not in columns:
                    conn.execute(f'ALTER TABLE lease ADD COLUMN {name} {kind}')
            conn.commit()
        self.request_db_path = self.dir.with_name(self.dir.name + '.request-journal') / 'requests.db'
        self._init_request_journal()
        with self._request_conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            columns = {row[1] for row in conn.execute('PRAGMA table_info(requests)')}
            for name, kind in [('dispatch_sequence', 'INTEGER'), ('sequence_scope', 'TEXT')]:
                if name not in columns:
                    conn.execute(f'ALTER TABLE requests ADD COLUMN {name} {kind}')
            conn.execute('CREATE TABLE IF NOT EXISTS sequence_floors (holder TEXT NOT NULL, scope TEXT NOT NULL, floor INTEGER NOT NULL, PRIMARY KEY(holder,scope))')
            conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS request_sequence ON requests(holder,sequence_scope,dispatch_sequence) WHERE dispatch_sequence IS NOT NULL')
            conn.commit()

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=10000")
            yield conn
        finally:
            conn.close()

    def _init_request_journal(self):
        # A state.db restore must not rewind admission, its clock, or its identity.
        # Keep initialization serialized with old-database migration and the pointer.
        with self._conn() as main:
            main.execute('BEGIN IMMEDIATE')
            expected = main.execute("SELECT value FROM request_meta WHERE name='request_storage_id'").fetchone()
            exists = self.request_db_path.is_file()
            if expected and not exists:
                raise JournalError('independent request journal missing; restore its trusted current backup before serving')
            self.request_db_path.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(self.request_db_path.parent, 0o700)
            with closing(sqlite3.connect(self.request_db_path, isolation_level=None)) as conn:
                conn.row_factory = sqlite3.Row
                conn.executescript('BEGIN IMMEDIATE;\n' + _REQUEST_SCHEMA)
                if 'task_snapshot' not in {r[1] for r in conn.execute('PRAGMA table_info(requests)')}:
                    conn.execute('ALTER TABLE requests ADD COLUMN task_snapshot TEXT')
                storage = conn.execute("SELECT value FROM request_meta WHERE name='storage_id'").fetchone()
                if exists and not storage:
                    raise JournalError('independent request journal incomplete; restore its trusted current backup before serving')
                if storage and expected and storage[0] != expected[0]:
                    raise JournalError('independent request journal identity mismatch; reconcile backups before serving')
                if not storage:
                    # Legacy upgrade is a new proof epoch, even when old rows survive.
                    for table in ('requests', 'request_events', 'request_meta'):
                        for row in main.execute('SELECT * FROM ' + table):
                            cols = ','.join(row.keys())
                            conn.execute(f"INSERT INTO {table}({cols}) VALUES ({','.join('?' * len(row))})", tuple(row))
                    for task in main.execute('SELECT * FROM tasks WHERE request_id IS NOT NULL'):
                        snapshot = dict(task); snapshot['case_ids'] = json.loads(snapshot['case_ids'])
                        conn.execute('UPDATE requests SET task_snapshot=? WHERE request_id=?',
                                     (json.dumps(snapshot), task['request_id']))
                    now = self._request_now(conn)
                    storage = ('storage-' + secrets.token_hex(16),)
                    for key, value in (('storage_id', storage[0]), ('journal_id', 'journal-' + secrets.token_hex(16)),
                                       ('journal_since', now)):
                        conn.execute('INSERT OR REPLACE INTO request_meta(name,value) VALUES(?,?)', (key,value))
                conn.commit()
            os.chmod(self.request_db_path, 0o600)
            main.execute("INSERT OR REPLACE INTO request_meta(name,value) VALUES('request_storage_id',?)", (storage[0],))
            # Legacy rows cease to be authoritative after the separate journal commits.
            for table in ('requests', 'request_events'):
                main.execute('DELETE FROM ' + table)
            main.commit()

    @contextmanager
    def _request_conn(self):
        # mode=rw refuses deletion during a running server instead of creating emptiness.
        conn = sqlite3.connect(self.request_db_path.resolve().as_uri() + '?mode=rw', uri=True,
                               timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute('PRAGMA busy_timeout=10000')
            yield conn
        finally:
            conn.close()

    def journal_identity(self):
        with self._request_conn() as conn:
            return dict(conn.execute("SELECT name,value FROM request_meta WHERE name IN ('journal_id','journal_since')"))

    def reset_journal_identity(self, reason):
        if not isinstance(reason, str) or not reason.strip():
            raise JournalError('journal reset requires an operator reason')
        with self.bed_lock() as idle:
            if not idle:
                raise JournalError('bed is busy; stop and reconcile the runner before journal reset')
            with self._request_conn() as conn:
                conn.execute('BEGIN IMMEDIATE')
                now = self._request_now(conn)
                for key, value in (('journal_id', 'journal-' + secrets.token_hex(16)),
                                   ('journal_since', now), ('reset_reason', reason.strip())):
                    conn.execute('INSERT OR REPLACE INTO request_meta(name,value) VALUES(?,?)', (key,value))
                conn.commit()
        return self.journal_identity()

    @staticmethod
    def _request_now(conn):
        floor = conn.execute("SELECT max(value) FROM request_meta WHERE name IN ('clock_floor','journal_since')").fetchone()[0]
        now = max(time.time(), floor or 0.0)
        conn.execute("INSERT INTO request_meta(name,value) VALUES('clock_floor',?) "
                     "ON CONFLICT(name) DO UPDATE SET value=max(value,excluded.value)", (now,))
        return now

    def request_lock_path(self, request_id):
        # Fixed stripes avoid retaining a lock inode forever for every expired request.
        return self.dir / ('request-' + hashlib.sha256(request_id.encode()).hexdigest()[:2] + '.lock')

    @contextmanager
    def request_lock(self, request_id: str):
        path = self.request_lock_path(request_id)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def reserve_request(self, request_id, holder, sha256, not_after=None, admission_error=None, module=None, dispatch_sequence=None, sequence_scope=None):
        with self._request_conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            now = self._request_now(conn)
            row = conn.execute('SELECT * FROM requests WHERE request_id=?', (request_id,)).fetchone()
            if row:
                conn.commit()
                return dict(row), False
            floor = conn.execute('SELECT floor FROM sequence_floors WHERE holder=? AND scope=?', (holder, sequence_scope)).fetchone()
            collected = conn.execute('SELECT 1 FROM request_tombstones WHERE request_id=?', (request_id,)).fetchone()
            used = conn.execute('SELECT 1 FROM requests WHERE holder=? AND sequence_scope=? AND dispatch_sequence=?', (holder,sequence_scope,dispatch_sequence)).fetchone() if dispatch_sequence is not None else None
            if collected or used or (floor and dispatch_sequence is not None and dispatch_sequence <= floor[0]):
                conn.commit()
                return {'collected': True}, False
            error = admission_error
            reply = json.dumps({'ok': False, 'error': error, 'stage': 'admission', 'reached_device': False,
                                'request_id': request_id, 'request_record': 'recorded'}) if error else None
            conn.execute('INSERT INTO requests(request_id,holder,xlsx_sha256,not_after,received_at,state,stage,reply,module) '
                         'VALUES(?,?,?,?,?,?,?,?,?)', (request_id,holder,sha256,not_after if not_after is not None else '',now,'rejected' if error else 'received','admission',reply,module))
            conn.execute('UPDATE requests SET dispatch_sequence=?,sequence_scope=? WHERE request_id=?', (dispatch_sequence,sequence_scope,request_id))
            row = dict(conn.execute('SELECT * FROM requests WHERE request_id=?', (request_id,)).fetchone())
            self._request_event(conn,request_id)
            conn.commit()
            return row, True

    def update_request(self, request_id, **fields):
        with self._request_conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            before = conn.execute('SELECT state FROM requests WHERE request_id=?',(request_id,)).fetchone()
            conn.execute('UPDATE requests SET ' + ','.join(k+'=?' for k in fields) +
                         ' WHERE request_id=?', (*fields.values(),request_id))
            if before and 'state' in fields and before[0] != fields['state']:
                self._request_event(conn,request_id)
            conn.commit()

    @staticmethod
    def _request_event(conn, request_id):
        conn.execute('INSERT INTO request_events(request_id,state,event_at,task_id,stage,reached_device) '
                     'SELECT request_id,state,?,task_id,stage,reached_device FROM requests WHERE request_id=?',
                     (StateStore._request_now(conn),request_id))

    def flush_request_events(self, append):
        # At least once: a crash between append and commit may repeat the same event_id,
        # but cannot lose a committed transition. Never discard a failed append.
        while True:
            with self._request_conn() as conn:
                conn.execute('BEGIN IMMEDIATE')
                rows = conn.execute('SELECT * FROM request_events ORDER BY event_id LIMIT 128').fetchall()
                if not rows:
                    conn.commit()
                    return
                for row in rows:
                    if not append(dict(row)):
                        conn.commit()
                        return
                    conn.execute('DELETE FROM request_events WHERE event_id=?',(row['event_id'],))
                conn.commit()

    def count_gc_requests(self, through_sequence=None, holder=None, sequence_scope=None):
        if through_sequence is None or holder is None or sequence_scope is None:
            return 0  # Time-based artifact pruning must never collect request history.
        if type(through_sequence) is not int or not 0 <= through_sequence <= 9007199254740991:
            raise JournalError('through_sequence must be a nonnegative safe integer')
        with self._request_conn() as conn:
            return conn.execute("SELECT count(*) FROM requests WHERE holder=? AND sequence_scope=? AND dispatch_sequence<=? AND state IN ('rejected','started','not_started')", (holder,sequence_scope,through_sequence)).fetchone()[0]

    def gc_requests(self, through_sequence=None, holder=None, sequence_scope=None):
        if through_sequence is None or holder is None or sequence_scope is None:
            return 0
        if type(through_sequence) is not int or not 0 <= through_sequence <= 9007199254740991:
            raise JournalError('through_sequence must be a nonnegative safe integer')
        with self._request_conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            if conn.execute("SELECT 1 FROM requests WHERE holder=? AND sequence_scope=? AND dispatch_sequence<=? AND state NOT IN ('rejected','started','not_started')", (holder,sequence_scope,through_sequence)).fetchone():
                raise JournalError('pending request in sequence range; reconcile before collection')
            rows = conn.execute('SELECT request_id,not_after FROM requests WHERE holder=? AND sequence_scope=? AND dispatch_sequence<=?', (holder,sequence_scope,through_sequence)).fetchall()
            conn.execute('INSERT INTO sequence_floors VALUES(?,?,?) ON CONFLICT(holder,scope) DO UPDATE SET floor=max(floor,excluded.floor)', (holder,sequence_scope,through_sequence))
            conn.executemany('INSERT OR IGNORE INTO request_tombstones(request_id,not_after) VALUES(?,?)', [(row['request_id'],row['not_after']) for row in rows])
            conn.executemany('DELETE FROM requests WHERE request_id=?', [(row['request_id'],) for row in rows])
            conn.commit()
            return len(rows)

    def sequence_floor(self, holder, sequence_scope):
        with self._request_conn() as conn:
            row = conn.execute('SELECT floor FROM sequence_floors WHERE holder=? AND scope=?', (holder,sequence_scope)).fetchone()
            return int(row[0]) if row else 0

    def request_snapshot(self, request_id, holder):
        with self._request_conn() as conn:
            conn.execute('BEGIN IMMEDIATE')
            now = self._request_now(conn)
            row = conn.execute('SELECT * FROM requests WHERE request_id=? AND holder=?',
                               (request_id,holder)).fetchone()
            floor = conn.execute("SELECT value FROM request_meta WHERE name='gc_before'").fetchone()
            conn.commit()
            since = conn.execute("SELECT value FROM request_meta WHERE name='journal_since'").fetchone()[0]
            return (dict(row) if row else None), now, max(since, floor[0] if floor else since)

    # ── Test environment lock ────────────────────────────
    def try_bed_lock(self, *, shared: bool = False) -> int | None:
        """Acquire the test environment lock without blocking; return the held fd (caller closes it or passes it to a child)."""
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return None
        return fd

    def bed_busy(self) -> bool:
        fd = self.try_bed_lock()
        if fd is None:
            return True
        os.close(fd)
        return False

    @contextmanager
    def bed_lock(self, *, shared: bool = False) -> Iterator[bool]:
        fd = self.try_bed_lock(shared=shared)
        try:
            yield fd is not None
        finally:
            if fd is not None:
                os.close(fd)

    # ── Lease ────────────────────────────────────────────
    def _next_token(self, conn: sqlite3.Connection) -> int:
        conn.execute("INSERT OR IGNORE INTO counters(name, value) VALUES ('fencing', 0)")
        conn.execute("UPDATE counters SET value = value + 1 WHERE name='fencing'")
        return int(conn.execute("SELECT value FROM counters WHERE name='fencing'").fetchone()[0])

    def _current(self, conn: sqlite3.Connection) -> sqlite3.Row | None:
        row = conn.execute("SELECT * FROM lease WHERE bed=?", (BED,)).fetchone()
        if row is None or row["released"] or row["clock_epoch"] != self.clock_epoch or row["monotonic_deadline"] is None or row["monotonic_deadline"] <= time.monotonic():
            return None
        return row

    def _public(self, row: sqlite3.Row) -> dict[str, Any]:
        return {"lease_id": row["lease_id"], "holder": row["holder"], "token": row["token"],
                "expires_at": int(row["expires_at"]),
                "expires_in_s": max(0, int(row["monotonic_deadline"] - time.monotonic()))}

    def acquire(self, holder: str) -> dict[str, Any]:
        now = time.time()
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                current = self._current(conn)
                if current is not None and current["holder"] != holder:
                    conn.execute("COMMIT")
                    raise LeaseError(
                        f"bed is leased by {current['holder']} for another "
                        f"{int(current['monotonic_deadline'] - time.monotonic())}s")
                if current is not None:
                    conn.execute("UPDATE lease SET expires_at=?,monotonic_deadline=?,clock_epoch=? WHERE bed=?",
                                 (now + self.lease_ttl_s, time.monotonic()+self.lease_ttl_s, self.clock_epoch, BED))
                    row = conn.execute("SELECT * FROM lease WHERE bed=?", (BED,)).fetchone()
                    conn.execute("COMMIT")
                    return {**self._public(row), "renewed": True}
                token = self._next_token(conn)
                lease_id = "lease-" + secrets.token_hex(8)
                conn.execute(
                    "INSERT INTO lease(bed, lease_id, holder, token, acquired_at, expires_at,"
                    " released,monotonic_deadline,clock_epoch) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?) ON CONFLICT(bed) DO UPDATE SET"
                    " lease_id=excluded.lease_id, holder=excluded.holder, token=excluded.token,"
                    " acquired_at=excluded.acquired_at, expires_at=excluded.expires_at,"
                    " released=0,monotonic_deadline=excluded.monotonic_deadline,clock_epoch=excluded.clock_epoch", (BED, lease_id, holder, token, now, now + self.lease_ttl_s, time.monotonic()+self.lease_ttl_s,self.clock_epoch))
                row = conn.execute("SELECT * FROM lease WHERE bed=?", (BED,)).fetchone()
                conn.execute("COMMIT")
            except LeaseError:
                raise
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return {**self._public(row), "renewed": False}

    def check(self, holder: str, lease_id: str, token: Any) -> dict[str, Any]:
        with self._conn() as conn:
            current = self._current(conn)
        if current is None:
            raise LeaseError("no active lease on this bed; call lease_acquire first")
        if current["holder"] != holder or current["lease_id"] != lease_id:
            raise LeaseError("this lease is not held by you (expired or taken over)")
        try:
            token_value = int(token)
        except (TypeError, ValueError):
            raise LeaseError("token must be the integer returned by lease_acquire") from None
        if token_value != current["token"]:
            raise LeaseError("stale fencing token; the lease was re-acquired since")
        return self._public(current)

    def heartbeat(self, holder: str, lease_id: str, token: Any) -> dict[str, Any]:
        self.check(holder, lease_id, token)
        with self._conn() as conn:
            conn.execute("UPDATE lease SET expires_at=?,monotonic_deadline=? WHERE bed=? AND lease_id=?",
                         (time.time() + self.lease_ttl_s, time.monotonic()+self.lease_ttl_s, BED, lease_id))
            row = conn.execute("SELECT * FROM lease WHERE bed=?", (BED,)).fetchone()
        return self._public(row)

    def release(self, holder: str, lease_id: str, token: Any) -> None:
        self.check(holder, lease_id, token)
        with self._conn() as conn:
            conn.execute("UPDATE lease SET released=1 WHERE bed=? AND lease_id=?",
                         (BED, lease_id))

    def status(self) -> dict[str, Any]:
        with self._conn() as conn:
            current = self._current(conn)
        return {"leased": current is not None,
                **(self._public(current) if current is not None else {}),
                "bed_busy": self.bed_busy()}

    def expire_now_for_tests(self) -> None:
        with self._conn() as conn:
            conn.execute("UPDATE lease SET monotonic_deadline=0 WHERE bed=?", (BED,))

    # ── Tasks ────────────────────────────────────────────
    def record_task(self, **fields: Any) -> None:
        fields = dict(fields)
        request_id = fields.get("request_id")
        execution = fields.pop('managed_execution', None)
        if execution is not None and not request_id:
            raise JournalError('managed execution requires a journalled request')
        snapshot = json.dumps(fields)
        fields["case_ids"] = json.dumps(fields["case_ids"])
        columns = ", ".join(fields)
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(f"INSERT INTO tasks({columns}) VALUES ({', '.join('?' * len(fields))})",
                         tuple(fields.values()))
            if execution is not None:
                conn.execute("INSERT INTO managed_execution(task_id,request_id,workbook,contract,requirements) "
                             "VALUES (?,?,?,?,?)", (fields["task_id"], request_id, fields["xlsx_sha256"],
                                                    execution["contract"], json.dumps(execution["requirements"])))
            conn.commit()
        # Launch occurs only after both commits. A crash in between has not launched.
        if request_id:
            self.update_request(request_id, state='starting', task_id=fields['task_id'], task_snapshot=snapshot)

    def managed_execution(self, task_id: str):
        """Resolve only through the immutable task. Neither a result nor a directory supplies its own binding."""
        with self._conn() as conn:
            row = conn.execute("SELECT m.*, t.staging_dir FROM managed_execution m JOIN tasks t USING(task_id) "
                               "WHERE m.task_id=? AND t.request_id=m.request_id AND t.xlsx_sha256=m.workbook",
                               (task_id,)).fetchone()
            if row is None:
                return None
            steps = conn.execute("SELECT physical_row,phase,digest FROM managed_steps WHERE task_id=? "
                                 "ORDER BY rowid", (task_id,)).fetchall()
        return {**dict(row), 'requirements':json.loads(row['requirements']),
                'steps':[(s[0],s[1],s[2]) for s in steps]}

    def _live_execution(self, conn, task_id):
        current = self._current(conn)
        if current is None:
            return False
        return conn.execute(
            "SELECT 1 FROM tasks t JOIN managed_execution m USING(task_id) "
            "WHERE t.task_id=? AND t.lease_id=? AND t.token=? AND t.holder=? "
            "AND t.request_id=m.request_id AND t.xlsx_sha256=m.workbook AND m.receipt IS NULL",
            (task_id, current['lease_id'], current['token'], current['holder'])).fetchone() is not None

    def managed_active(self, task_id):
        with self._conn() as conn:
            return self._live_execution(conn, task_id)

    def begin_managed(self, task_id, contract, workbook, directory):
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if not self._live_execution(conn, task_id):
                raise JournalError("managed task lease is not active")
            claimed = conn.execute(
                "UPDATE managed_execution SET started=1 WHERE task_id=? AND contract=? AND workbook=? AND started=0 "
                "AND EXISTS (SELECT 1 FROM tasks t WHERE t.task_id=? AND t.staging_dir=?)",
                (task_id, contract, workbook, task_id, str(directory)))
            if claimed.rowcount != 1:
                raise JournalError("managed task is not available")
            conn.commit()

    def record_managed_step(self, task_id, row, phase, digest):
        # An interrupted lease may still leave evidence of a step that was already sent.
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                stored = conn.execute(
                    "INSERT INTO managed_steps(task_id,physical_row,phase,digest) "
                    "SELECT task_id,?,?,? FROM managed_execution WHERE task_id=? AND started=1 AND receipt IS NULL",
                    (row, phase, digest, task_id))
            except sqlite3.IntegrityError:
                conn.rollback()
                return False
            conn.commit()
            return stored.rowcount == 1

    def finish_managed(self, task_id, digest, skipped_items=None):
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if not self._live_execution(conn, task_id):
                return False
            job = conn.execute("SELECT requirements FROM managed_execution WHERE task_id=? AND started=1",
                               (task_id,)).fetchone()
            if not job:
                return False
            req_map = json.loads(job[0])
            if isinstance(skipped_items, (str, bytes)):
                return False
            skip_set = set(skipped_items) if skipped_items else set()
            if skip_set and (not all(isinstance(k, str) and k in req_map for k in skip_set)):
                return False
            active_groups = {k: v for k, v in req_map.items() if k not in skip_set}
            expected = [(row['row'], phase) for row in sorted(
                (s for group in active_groups.values() for s in group), key=lambda s:s['row'])
                for phase in ('started', 'sent', 'restored')]
            actual = conn.execute("SELECT physical_row,phase FROM managed_steps WHERE task_id=? ORDER BY rowid",
                                  (task_id,)).fetchall()
            if not expected or expected != [tuple(r) for r in actual]:
                return False
            conn.execute("UPDATE managed_execution SET receipt=? WHERE task_id=?", (digest, task_id))
            conn.commit()
            return True

    def protected_request_tasks(self):
        with self._request_conn() as conn:
            return {r[0] for r in conn.execute("SELECT task_id FROM requests WHERE task_id IS NOT NULL "
                    "",())}

    def task_request(self, task_id):
        with self._conn() as conn:
            row = conn.execute('SELECT request_id FROM tasks WHERE task_id=?',(task_id,)).fetchone()
        if row:
            return row[0]
        with self._request_conn() as conn:
            row = conn.execute('SELECT request_id FROM requests WHERE task_id=?', (task_id,)).fetchone()
            return row[0] if row else None

    def task(self, task_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            with self._request_conn() as conn:
                saved = conn.execute('SELECT task_snapshot FROM requests WHERE task_id=?', (task_id,)).fetchone()
                return json.loads(saved[0]) if saved and saved[0] else None
        data = dict(row)
        data["case_ids"] = json.loads(data["case_ids"])
        return data

    def tasks_created_before(self, epoch: float) -> list[str]:
        with self._conn() as conn:
            rows = conn.execute("SELECT task_id FROM tasks WHERE created_at<?",
                                (epoch,)).fetchall()
        return [row[0] for row in rows]

    def delete_tasks(self, task_ids: list[str]) -> None:
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for table in ("managed_steps", "managed_execution", "tasks"):
                conn.executemany("DELETE FROM " + table + " WHERE task_id=?", [(t,) for t in task_ids])
            conn.commit()

    def next_delivery(self, module: str, autoid: str, after_epoch: float) -> float | None:
        """Next delivery timestamp after after_epoch for the same staging directory (module + autoid); None if none."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT MIN(deliver_epoch) FROM tasks WHERE module=? AND autoid=? AND deliver_epoch>?",
                (module, autoid, after_epoch)).fetchone()
        return float(row[0]) if row and row[0] is not None else None

    def has_task_digest(self, module: str, digest: str) -> bool:
        with self._conn() as conn:
            return conn.execute("SELECT 1 FROM tasks WHERE module=? AND xlsx_sha256=? LIMIT 1",
                                (module, digest)).fetchone() is not None

    # ── Init challenges ──────────────────────────────────
    def new_challenge(self, holder: str, lease_id: str, plan: dict[str, Any],
                      ttl_s: int = 300) -> str:
        code = secrets.token_hex(4)
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO init_challenges(code_hash, holder, lease_id, plan_json, expires_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (hashlib.sha256(code.encode()).hexdigest(), holder, lease_id,
                 json.dumps(plan, sort_keys=True), time.time() + ttl_s))
        return code

    def consume_challenge(self, code: str, holder: str, lease_id: str) -> dict[str, Any]:
        digest = hashlib.sha256(str(code or "").encode()).hexdigest()
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM init_challenges WHERE code_hash=?",
                               (digest,)).fetchone()
            if (row is None or row["used"] or row["expires_at"] < time.time()
                    or row["holder"] != holder or row["lease_id"] != lease_id):
                conn.execute("COMMIT")
                raise LeaseError("confirmation code is unknown, used, expired, or not yours; "
                                 "call init_device with step=prepare again")
            conn.execute("UPDATE init_challenges SET used=1 WHERE code_hash=?", (digest,))
            conn.execute("COMMIT")
        return json.loads(row["plan_json"])
