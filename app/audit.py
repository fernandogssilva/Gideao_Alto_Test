import hashlib
import json
from datetime import datetime, timezone

from app.config import settings

_previous_hash: str = "GENESIS"


def _compute_hash(data: dict, prev: str) -> str:
    payload = json.dumps(data, sort_keys=True) + prev
    return hashlib.sha256(payload.encode()).hexdigest()


async def log_audit(db, actor: str, action: str, resource_type: str,
                    resource_id: str = "", detail: str = ""):
    global _previous_hash
    now = datetime.now(timezone.utc).isoformat()
    entry = {
        "timestamp": now,
        "actor": actor,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "detail": detail,
    }
    integrity = _compute_hash(entry, _previous_hash)

    await db.execute(
        """INSERT INTO audit_log
           (timestamp, actor, action, resource_type, resource_id, detail,
            integrity_hash, previous_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (now, actor, action, resource_type, resource_id, detail,
         integrity, _previous_hash),
    )
    _previous_hash = integrity

    with open(settings.audit_log_path, "a", encoding="utf-8") as f:
        entry["integrity_hash"] = integrity
        f.write(json.dumps(entry) + "\n")


async def verify_chain(db) -> dict:
    cursor = await db.execute(
        "SELECT * FROM audit_log ORDER BY id ASC"
    )
    rows = await cursor.fetchall()
    if not rows:
        return {"valid": True, "entries": 0}

    prev = "GENESIS"
    broken_at = None
    for row in rows:
        entry = {
            "timestamp": row["timestamp"],
            "actor": row["actor"],
            "action": row["action"],
            "resource_type": row["resource_type"],
            "resource_id": row["resource_id"] or "",
            "detail": row["detail"],
        }
        expected = _compute_hash(entry, prev)
        if expected != row["integrity_hash"]:
            broken_at = row["id"]
            break
        prev = row["integrity_hash"]

    return {
        "valid": broken_at is None,
        "entries": len(rows),
        "broken_at_id": broken_at,
    }
