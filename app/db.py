from contextlib import contextmanager
import json
import sqlite3
import threading
import time

from .config import DATA_DIR
from .models import display_label, entity_id, normalize

CURRENT_SCHEMA_VERSION = 4

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version(
    version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cases(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    notes TEXT DEFAULT '',
    layout TEXT DEFAULT '{}',
    created REAL,
    updated REAL
);
CREATE TABLE IF NOT EXISTS entities(
    case_id INTEGER,
    id TEXT,
    type TEXT,
    value TEXT,
    attrs TEXT,
    root INTEGER DEFAULT 0,
    pivot INTEGER DEFAULT 1,
    created REAL,
    PRIMARY KEY(case_id, id)
);
CREATE TABLE IF NOT EXISTS edges(
    case_id INTEGER,
    src TEXT,
    dst TEXT,
    label TEXT,
    source TEXT,
    PRIMARY KEY(case_id, src, dst, label)
);
CREATE TABLE IF NOT EXISTS runs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER,
    entity_id TEXT,
    module TEXT,
    status TEXT,
    message TEXT,
    found INTEGER,
    started REAL,
    finished REAL
);
CREATE INDEX IF NOT EXISTS runs_case ON runs(case_id, entity_id);
"""


def merge_attrs(old: dict, new: dict) -> dict:
    out = dict(old)
    for k, v in (new or {}).items():
        if v is None or v == "" or v == [] or v == {}:
            continue
        cur = out.get(k)
        if isinstance(v, list) and isinstance(cur, list):
            seen = {json.dumps(x, sort_keys=True, default=str) for x in cur}
            merged = list(cur)
            for x in v:
                s = json.dumps(x, sort_keys=True, default=str)
                if s not in seen:
                    seen.add(s)
                    merged.append(x)
            out[k] = merged
        elif isinstance(v, dict) and isinstance(cur, dict):
            out[k] = {**cur, **v}
        else:
            out[k] = v
    return out


class DB:
    def __init__(self, path=DATA_DIR / "osint.db"):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self._batch_depth = 0
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.executescript(SCHEMA)
            self._migrate()
            self.conn.commit()

    def _migrate(self) -> None:
        row = self.conn.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
        if row is None:
            ver = 0
            self.conn.execute("INSERT INTO schema_version(version) VALUES(0)")
        else:
            ver = int(row["version"])

        if ver < 1:
            cols = {r[1] for r in self.conn.execute("PRAGMA table_info(cases)")}
            if "layout" not in cols:
                self.conn.execute("ALTER TABLE cases ADD COLUMN layout TEXT DEFAULT '{}'")
            ver = 1
            self.conn.execute("UPDATE schema_version SET version=?", (ver,))

        if ver < 2:
            self.conn.executescript("""
                CREATE INDEX IF NOT EXISTS entities_case_type ON entities(case_id, type);
                CREATE INDEX IF NOT EXISTS edges_case_src ON edges(case_id, src);
                CREATE INDEX IF NOT EXISTS edges_case_dst ON edges(case_id, dst);
                CREATE INDEX IF NOT EXISTS runs_case_module ON runs(case_id, module, status);
            """)
            ver = 2
            self.conn.execute("UPDATE schema_version SET version=?", (ver,))

        if ver < 3:
            self.conn.executescript("""
                CREATE TABLE IF NOT EXISTS entity_history(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id INTEGER NOT NULL,
                    entity_id TEXT NOT NULL,
                    ts REAL NOT NULL,
                    diff_json TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_entity_history ON entity_history(case_id, entity_id, ts);

                CREATE TABLE IF NOT EXISTS entity_meta(
                    case_id INTEGER NOT NULL,
                    entity_id TEXT NOT NULL,
                    notes TEXT DEFAULT '',
                    tags_json TEXT DEFAULT '[]',
                    color TEXT DEFAULT '',
                    PRIMARY KEY(case_id, entity_id)
                );

                CREATE TABLE IF NOT EXISTS evidence(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id INTEGER NOT NULL,
                    entity_id TEXT DEFAULT '',
                    kind TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    ts REAL NOT NULL,
                    ots_status TEXT DEFAULT '',
                    meta_json TEXT DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id, ts);

                CREATE TABLE IF NOT EXISTS watchlists(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id INTEGER UNIQUE NOT NULL,
                    interval_hours REAL DEFAULT 24,
                    enabled INTEGER DEFAULT 0,
                    last_run REAL DEFAULT 0,
                    next_run REAL DEFAULT 0,
                    last_diff_json TEXT DEFAULT '{}'
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS entities_fts USING fts5(
                    case_id UNINDEXED,
                    entity_id UNINDEXED,
                    etype,
                    value,
                    attrs_text
                );
            """)
            # Poblar FTS5 con entidades existentes
            rows = self.conn.execute("SELECT case_id, id, type, value, attrs FROM entities").fetchall()
            for r in rows:
                self.conn.execute(
                    "INSERT INTO entities_fts(case_id, entity_id, etype, value, attrs_text) VALUES(?,?,?,?,?)",
                    (r["case_id"], r["id"], r["type"], r["value"], r["attrs"] or "{}"),
                )
            ver = 3
            self.conn.execute("UPDATE schema_version SET version=?", (ver,))

        if ver < 4:
            self.conn.executescript("""
                CREATE TABLE IF NOT EXISTS ach_matrices(
                    case_id INTEGER PRIMARY KEY,
                    data_json TEXT NOT NULL DEFAULT '{}',
                    updated REAL NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS opsec_rules(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    pattern TEXT NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'regex',
                    severity TEXT NOT NULL DEFAULT 'media',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created REAL NOT NULL DEFAULT 0
                );
            """)
            ver = 4
            self.conn.execute("UPDATE schema_version SET version=?", (ver,))

    def schema_version(self) -> int:
        with self.lock:
            row = self.conn.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
            return int(row["version"]) if row else 0

    def _commit(self) -> None:
        if self._batch_depth == 0:
            self.conn.commit()

    @contextmanager
    def batch(self):
        """Agrupa múltiples escrituras SQLite en un único commit al salir del bloque."""
        with self.lock:
            self._batch_depth += 1
            try:
                yield
            except Exception:
                self._batch_depth -= 1
                if self._batch_depth == 0:
                    self.conn.rollback()
                raise
            else:
                self._batch_depth -= 1
                if self._batch_depth == 0:
                    self.conn.commit()

    # ---------- casos ----------
    def list_cases(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT c.*, (SELECT COUNT(*) FROM entities e WHERE e.case_id = c.id) AS entities "
                "FROM cases c ORDER BY updated DESC"
            ).fetchall()
        return [{k: v for k, v in dict(r).items() if k != "layout"} for r in rows]

    def create_case(self, name: str) -> dict:
        now = time.time()
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO cases(name, created, updated) VALUES(?,?,?)", (name.strip() or "Caso sin nombre", now, now)
            )
            self._commit()
        return self.get_case(cur.lastrowid)

    def get_case(self, case_id: int) -> dict | None:
        with self.lock:
            row = self.conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
        if not row:
            return None
        case = dict(row)
        try:
            case["layout"] = json.loads(case.get("layout") or "{}")
        except ValueError:
            case["layout"] = {}
        return case

    def update_case(self, case_id: int, name: str | None = None, notes: str | None = None,
                    layout: dict | None = None) -> dict | None:
        with self.lock:
            if layout is not None:
                self.conn.execute("UPDATE cases SET layout=? WHERE id=?", (json.dumps(layout, ensure_ascii=False), case_id))
            if name is not None:
                self.conn.execute("UPDATE cases SET name=? WHERE id=?", (name.strip() or "Caso sin nombre", case_id))
            if notes is not None:
                self.conn.execute("UPDATE cases SET notes=? WHERE id=?", (notes, case_id))
            self.touch(case_id)
        return self.get_case(case_id)

    def touch(self, case_id: int) -> None:
        with self.lock:
            self.conn.execute("UPDATE cases SET updated=? WHERE id=?", (time.time(), case_id))
            self._commit()

    def delete_case(self, case_id: int) -> None:
        with self.batch():
            for table in ("entities", "edges", "runs", "entity_history", "entity_meta", "evidence", "watchlists", "ach_matrices"):
                self.conn.execute(f"DELETE FROM {table} WHERE case_id=?", (case_id,))
            self.conn.execute("DELETE FROM entities_fts WHERE case_id=?", (case_id,))
            self.conn.execute("DELETE FROM cases WHERE id=?", (case_id,))

    # ---------- entidades ----------
    @staticmethod
    def _entity(row) -> dict:
        attrs = json.loads(row["attrs"] or "{}") if isinstance(row["attrs"], str) else (row["attrs"] or {})
        return {
            "id": row["id"],
            "type": row["type"],
            "value": row["value"],
            "attrs": attrs,
            "root": bool(row["root"]),
            "pivot": bool(row["pivot"]),
            "label": display_label(row["type"], row["value"], attrs),
        }

    def get_entity(self, case_id: int, eid: str) -> dict | None:
        with self.lock:
            row = self.conn.execute("SELECT * FROM entities WHERE case_id=? AND id=?", (case_id, eid)).fetchone()
        return self._entity(row) if row else None

    def _fts_upsert(self, case_id: int, eid: str, etype: str, value: str, attrs_json: str) -> None:
        self.conn.execute("DELETE FROM entities_fts WHERE case_id=? AND entity_id=?", (case_id, eid))
        self.conn.execute(
            "INSERT INTO entities_fts(case_id, entity_id, etype, value, attrs_text) VALUES(?,?,?,?,?)",
            (case_id, eid, etype, value, attrs_json),
        )

    def _fts_delete(self, case_id: int, eid: str) -> None:
        self.conn.execute("DELETE FROM entities_fts WHERE case_id=? AND entity_id=?", (case_id, eid))

    def _record_history(self, case_id: int, eid: str, old_attrs: dict, new_attrs: dict) -> None:
        ignore = {"_phash_src"}
        diff: dict[str, dict] = {}
        for k in set(old_attrs) | set(new_attrs):
            if k in ignore:
                continue
            ov, nv = old_attrs.get(k), new_attrs.get(k)
            if ov != nv:
                diff[k] = {"old": ov, "new": nv}
        if not diff:
            return
        self.conn.execute(
            "INSERT INTO entity_history(case_id, entity_id, ts, diff_json, snapshot_json) VALUES(?,?,?,?,?)",
            (case_id, eid, time.time(), json.dumps(diff, ensure_ascii=False), json.dumps(new_attrs, ensure_ascii=False)),
        )

    def upsert_entity(
        self, case_id: int, etype: str, value: str, attrs: dict | None = None, root: bool = False, pivot: bool = True
    ) -> tuple[dict, bool]:
        value = normalize(etype, value)
        eid = entity_id(etype, value)
        with self.lock:
            row = self.conn.execute("SELECT * FROM entities WHERE case_id=? AND id=?", (case_id, eid)).fetchone()
            if row:
                old_attrs = json.loads(row["attrs"] or "{}")
                merged = merge_attrs(old_attrs, attrs or {})
                new_root = max(int(row["root"]), int(root))
                new_pivot = max(int(row["pivot"]), int(pivot))
                attrs_json = json.dumps(merged, ensure_ascii=False)
                self.conn.execute(
                    "UPDATE entities SET attrs=?, root=?, pivot=? WHERE case_id=? AND id=?",
                    (attrs_json, new_root, new_pivot, case_id, eid),
                )
                self._record_history(case_id, eid, old_attrs, merged)
                self._fts_upsert(case_id, eid, etype, value, attrs_json)
                created = False
            else:
                merged = dict(attrs or {})
                new_root = int(root)
                new_pivot = int(pivot)
                attrs_json = json.dumps(merged, ensure_ascii=False)
                self.conn.execute(
                    "INSERT INTO entities(case_id, id, type, value, attrs, root, pivot, created) VALUES(?,?,?,?,?,?,?,?)",
                    (case_id, eid, etype, value, attrs_json, new_root, new_pivot, time.time()),
                )
                self._fts_upsert(case_id, eid, etype, value, attrs_json)
                created = True
            self._commit()
        ent = {
            "id": eid,
            "type": etype,
            "value": value,
            "attrs": merged,
            "root": bool(new_root),
            "pivot": bool(new_pivot),
            "label": display_label(etype, value, merged),
        }
        return ent, created

    def update_attrs(self, case_id: int, eid: str, attrs: dict, replace: bool = False) -> dict | None:
        """Fusiona atributos; con replace=True las claves dadas se sobrescriben (o se borran si valen None)."""
        with self.lock:
            row = self.conn.execute("SELECT * FROM entities WHERE case_id=? AND id=?", (case_id, eid)).fetchone()
            if not row:
                return None
            current = json.loads(row["attrs"] or "{}")
            if replace:
                merged = dict(current)
                for k, v in attrs.items():
                    if v is None:
                        merged.pop(k, None)
                    else:
                        merged[k] = v
            else:
                merged = merge_attrs(current, attrs)
            self.conn.execute(
                "UPDATE entities SET attrs=? WHERE case_id=? AND id=?", (json.dumps(merged, ensure_ascii=False), case_id, eid)
            )
            self._commit()
        return {
            "id": row["id"],
            "type": row["type"],
            "value": row["value"],
            "attrs": merged,
            "root": bool(row["root"]),
            "pivot": bool(row["pivot"]),
            "label": display_label(row["type"], row["value"], merged),
        }

    def delete_entity(self, case_id: int, eid: str) -> None:
        with self.batch():
            self.conn.execute("DELETE FROM entities WHERE case_id=? AND id=?", (case_id, eid))
            self.conn.execute("DELETE FROM edges WHERE case_id=? AND (src=? OR dst=?)", (case_id, eid, eid))
            self.conn.execute("DELETE FROM runs WHERE case_id=? AND entity_id=?", (case_id, eid))
            self._fts_delete(case_id, eid)

    def delete_entities(self, case_id: int, ids: list[str]) -> int:
        if not ids:
            return 0
        n = 0
        with self.batch():
            for i in range(0, len(ids), 400):
                chunk = ids[i:i + 400]
                ph = ",".join("?" for _ in chunk)
                n += self.conn.execute(f"DELETE FROM entities WHERE case_id=? AND id IN ({ph})", (case_id, *chunk)).rowcount
                self.conn.execute(
                    f"DELETE FROM edges WHERE case_id=? AND (src IN ({ph}) OR dst IN ({ph}))",
                    (case_id, *chunk, *chunk),
                )
                self.conn.execute(f"DELETE FROM runs WHERE case_id=? AND entity_id IN ({ph})", (case_id, *chunk))
                self.conn.execute(f"DELETE FROM entities_fts WHERE case_id=? AND entity_id IN ({ph})", (case_id, *chunk))
        return n

    # ---------- relaciones y ejecuciones ----------
    def add_edge(self, case_id: int, src: str, dst: str, label: str, source: str) -> bool:
        with self.lock:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO edges(case_id, src, dst, label, source) VALUES(?,?,?,?,?)",
                (case_id, src, dst, label, source),
            )
            self._commit()
        return cur.rowcount > 0

    def delete_edge(self, case_id: int, src: str, dst: str, label: str) -> bool:
        with self.lock:
            cur = self.conn.execute("DELETE FROM edges WHERE case_id=? AND src=? AND dst=? AND label=?",
                                    (case_id, src, dst, label))
            self._commit()
        return cur.rowcount > 0

    def add_run(self, case_id: int, eid: str, module: str, status: str, message: str, found: int, started: float) -> dict:
        now = time.time()
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO runs(case_id, entity_id, module, status, message, found, started, finished) VALUES(?,?,?,?,?,?,?,?)",
                (case_id, eid, module, status, message, found, started, now),
            )
            self._commit()
            rid = cur.lastrowid
        return {
            "id": rid,
            "case_id": case_id,
            "entity_id": eid,
            "module": module,
            "status": status,
            "message": message,
            "found": found,
            "started": started,
            "finished": now,
        }

    def completed_modules(self, case_id: int, eid: str, statuses: tuple[str, ...] = ("ok", "empty")) -> set[str]:
        """Consultas puntuales (D4): devuelve los módulos ya ejecutados sobre una entidad."""
        ph = ",".join("?" for _ in statuses)
        with self.lock:
            rows = self.conn.execute(
                f"SELECT DISTINCT module FROM runs WHERE case_id=? AND entity_id=? AND status IN ({ph})",
                (case_id, eid, *statuses),
            ).fetchall()
        return {r["module"] for r in rows}

    def entities_without_run(
        self, case_id: int, module: str, statuses: tuple[str, ...] = ("ok", "empty", "skipped")
    ) -> list[dict]:
        """Consultas puntuales (D4): entidades del caso que aún no ejecutaron el módulo dado."""
        ph = ",".join("?" for _ in statuses)
        with self.lock:
            rows = self.conn.execute(
                f"SELECT * FROM entities WHERE case_id=? AND id NOT IN ("
                f"SELECT entity_id FROM runs WHERE case_id=? AND module=? AND status IN ({ph})"
                f") ORDER BY created",
                (case_id, case_id, module, *statuses),
            ).fetchall()
        return [self._entity(r) for r in rows]

    def graph(self, case_id: int) -> dict:
        with self.lock:
            ents = self.conn.execute("SELECT * FROM entities WHERE case_id=? ORDER BY created", (case_id,)).fetchall()
            edges = self.conn.execute("SELECT src, dst, label, source FROM edges WHERE case_id=?", (case_id,)).fetchall()
            runs = self.conn.execute("SELECT * FROM runs WHERE case_id=? ORDER BY id", (case_id,)).fetchall()
        return {
            "entities": [self._entity(r) for r in ents],
            "edges": [dict(r) for r in edges],
            "runs": [dict(r) for r in runs],
            "meta": self.all_entity_meta(case_id),
        }

    # ---------- historial, metadatos, FTS5, merge, evidencia, watchlists ----------
    def get_entity_history(self, case_id: int, eid: str, limit: int = 50) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id, ts, diff_json, snapshot_json FROM entity_history WHERE case_id=? AND entity_id=? ORDER BY ts DESC LIMIT ?",
                (case_id, eid, limit),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "ts": r["ts"],
                "diff": json.loads(r["diff_json"] or "{}"),
                "snapshot": json.loads(r["snapshot_json"] or "{}"),
            }
            for r in rows
        ]

    def get_entity_meta(self, case_id: int, eid: str) -> dict:
        with self.lock:
            row = self.conn.execute(
                "SELECT notes, tags_json, color FROM entity_meta WHERE case_id=? AND entity_id=?",
                (case_id, eid),
            ).fetchone()
        if not row:
            return {"notes": "", "tags": [], "color": ""}
        return {"notes": row["notes"] or "", "tags": json.loads(row["tags_json"] or "[]"), "color": row["color"] or ""}

    def set_entity_meta(
        self, case_id: int, eid: str, notes: str | None = None, tags: list[str] | None = None, color: str | None = None
    ) -> dict:
        cur = self.get_entity_meta(case_id, eid)
        new_notes = cur["notes"] if notes is None else notes
        new_tags = cur["tags"] if tags is None else tags
        new_color = cur["color"] if color is None else color
        with self.lock:
            self.conn.execute(
                """
                INSERT INTO entity_meta(case_id, entity_id, notes, tags_json, color)
                VALUES(?,?,?,?,?)
                ON CONFLICT(case_id, entity_id) DO UPDATE SET
                    notes=excluded.notes, tags_json=excluded.tags_json, color=excluded.color
                """,
                (case_id, eid, new_notes, json.dumps(new_tags, ensure_ascii=False), new_color),
            )
            self._commit()
        return {"notes": new_notes, "tags": new_tags, "color": new_color}

    def all_entity_meta(self, case_id: int) -> dict[str, dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT entity_id, notes, tags_json, color FROM entity_meta WHERE case_id=?",
                (case_id,),
            ).fetchall()
        return {
            r["entity_id"]: {
                "notes": r["notes"] or "",
                "tags": json.loads(r["tags_json"] or "[]"),
                "color": r["color"] or "",
            }
            for r in rows
        }

    def global_search(self, query: str, limit: int = 100) -> list[dict]:
        q = (query or "").strip()
        if not q:
            return []
        results: list[dict] = []
        with self.lock:
            rows = []
            try:
                rows = self.conn.execute(
                    """
                    SELECT f.case_id, c.name AS case_name, f.entity_id, f.etype, f.value, e.attrs
                    FROM entities_fts f
                    JOIN cases c ON c.id = f.case_id
                    LEFT JOIN entities e ON e.case_id = f.case_id AND e.id = f.entity_id
                    WHERE entities_fts MATCH ?
                    LIMIT ?
                    """,
                    (q, limit),
                ).fetchall()
            except Exception:
                like = f"%{q}%"
                rows = self.conn.execute(
                    """
                    SELECT e.case_id, c.name AS case_name, e.id AS entity_id, e.type AS etype, e.value, e.attrs
                    FROM entities e
                    JOIN cases c ON c.id = e.case_id
                    WHERE e.value LIKE ? OR e.attrs LIKE ?
                    LIMIT ?
                    """,
                    (like, like, limit),
                ).fetchall()
        for r in rows:
            attrs = json.loads(r["attrs"] or "{}") if r["attrs"] else {}
            results.append({
                "case_id": r["case_id"],
                "case_name": r["case_name"],
                "entity_id": r["entity_id"],
                "type": r["etype"],
                "value": r["value"],
                "label": display_label(r["etype"], r["value"], attrs),
                "snippet": str(attrs)[:160],
            })
        return results

    def merge_cases(self, target_case_id: int, source_case_id: int) -> dict:
        if target_case_id == source_case_id:
            return {"entities": 0, "edges": 0}
        merged_ents = 0
        merged_edges = 0
        with self.lock:
            ents = self.conn.execute("SELECT * FROM entities WHERE case_id=?", (source_case_id,)).fetchall()
            edges = self.conn.execute("SELECT * FROM edges WHERE case_id=?", (source_case_id,)).fetchall()
            metas = self.conn.execute("SELECT * FROM entity_meta WHERE case_id=?", (source_case_id,)).fetchall()

        for e in ents:
            attrs = json.loads(e["attrs"] or "{}")
            self.upsert_entity(target_case_id, e["type"], e["value"], attrs, root=bool(e["root"]), pivot=bool(e["pivot"]))
            merged_ents += 1
        for ed in edges:
            if self.add_edge(target_case_id, ed["src"], ed["dst"], ed["label"], ed["source"]):
                merged_edges += 1
        for m in metas:
            self.set_entity_meta(
                target_case_id,
                m["entity_id"],
                notes=m["notes"],
                tags=json.loads(m["tags_json"] or "[]"),
                color=m["color"],
            )
        return {"entities": merged_ents, "edges": merged_edges}

    def add_evidence(
        self, case_id: int, entity_id: str, kind: str, filename: str, sha256: str, meta: dict | None = None
    ) -> dict:
        ts = time.time()
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO evidence(case_id, entity_id, kind, filename, sha256, ts, ots_status, meta_json) VALUES(?,?,?,?,?,?,?,?)",
                (case_id, entity_id or "", kind, filename, sha256, ts, "", json.dumps(meta or {}, ensure_ascii=False)),
            )
            self._commit()
            ev_id = cur.lastrowid
        return self.get_evidence(case_id, ev_id) or {}

    def list_evidence(self, case_id: int) -> list[dict]:
        with self.lock:
            rows = self.conn.execute("SELECT * FROM evidence WHERE case_id=? ORDER BY ts DESC", (case_id,)).fetchall()
        return [{**dict(r), "meta": json.loads(r["meta_json"] or "{}")} for r in rows]

    def get_evidence(self, case_id: int, ev_id: int) -> dict | None:
        with self.lock:
            row = self.conn.execute("SELECT * FROM evidence WHERE case_id=? AND id=?", (case_id, ev_id)).fetchone()
        if not row:
            return None
        return {**dict(row), "meta": json.loads(row["meta_json"] or "{}")}

    def update_evidence_ots(self, case_id: int, ev_id: int, ots_status: str) -> None:
        with self.lock:
            self.conn.execute("UPDATE evidence SET ots_status=? WHERE case_id=? AND id=?", (ots_status, case_id, ev_id))
            self._commit()

    def list_watchlists(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute("SELECT * FROM watchlists ORDER BY id").fetchall()
        return [{**dict(r), "last_diff": json.loads(r["last_diff_json"] or "{}")} for r in rows]

    def get_watchlist(self, case_id: int) -> dict | None:
        with self.lock:
            row = self.conn.execute("SELECT * FROM watchlists WHERE case_id=?", (case_id,)).fetchone()
        return {**dict(row), "last_diff": json.loads(row["last_diff_json"] or "{}")} if row else None

    def upsert_watchlist(self, case_id: int, interval_hours: float = 24.0, enabled: bool = True) -> dict:
        now = time.time()
        next_run = now + interval_hours * 3600 if enabled else 0
        with self.lock:
            self.conn.execute(
                """
                INSERT INTO watchlists(case_id, interval_hours, enabled, last_run, next_run, last_diff_json)
                VALUES(?,?,?,?,?,?)
                ON CONFLICT(case_id) DO UPDATE SET
                    interval_hours=excluded.interval_hours,
                    enabled=excluded.enabled,
                    next_run=excluded.next_run
                """,
                (case_id, float(interval_hours), int(enabled), 0, next_run, "{}"),
            )
            self._commit()
        return self.get_watchlist(case_id) or {}

    def delete_watchlist(self, case_id: int) -> None:
        with self.lock:
            self.conn.execute("DELETE FROM watchlists WHERE case_id=?", (case_id,))
            self._commit()

    # ---------- ACH matrices & OPSEC rules ----------
    def get_ach(self, case_id: int) -> dict | None:
        with self.lock:
            row = self.conn.execute("SELECT data_json, updated FROM ach_matrices WHERE case_id=?", (case_id,)).fetchone()
        if not row:
            return None
        try:
            data = json.loads(row["data_json"] or "{}")
        except ValueError:
            data = {}
        data["updated"] = row["updated"]
        return data

    def save_ach(self, case_id: int, data: dict) -> dict:
        now = time.time()
        clean = {k: v for k, v in data.items() if k != "updated"}
        with self.lock:
            self.conn.execute(
                "INSERT INTO ach_matrices(case_id, data_json, updated) VALUES(?,?,?) "
                "ON CONFLICT(case_id) DO UPDATE SET data_json=excluded.data_json, updated=excluded.updated",
                (case_id, json.dumps(clean, ensure_ascii=False), now),
            )
            self._commit()
        return {**clean, "updated": now}

    def list_opsec_rules(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute("SELECT * FROM opsec_rules ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def add_opsec_rule(self, name: str, pattern: str, kind: str = "regex", severity: str = "media") -> dict:
        now = time.time()
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO opsec_rules(name, pattern, kind, severity, enabled, created) VALUES(?,?,?,?,1,?)",
                (name.strip()[:80], pattern.strip()[:500], kind, severity, now),
            )
            self._commit()
            row = self.conn.execute("SELECT * FROM opsec_rules WHERE id=?", (cur.lastrowid,)).fetchone()
        return dict(row)

    def delete_opsec_rule(self, rule_id: int) -> bool:
        with self.lock:
            cur = self.conn.execute("DELETE FROM opsec_rules WHERE id=?", (rule_id,))
            self._commit()
        return cur.rowcount > 0


db = DB()
