"""A whole space server in memory: keys, entries, blobs and the change feed.

It extends the key-ring fake of :mod:`tests.space_fake_server` with the routes the verbs use. It
keeps what the real server keeps (the chain a client verifies, ``If-Match`` and ``If-None-Match``,
a blob's size and hash, tombstone states) and nothing else: it checks no signature and no age.
The space id is the group id, as the client's ruling has it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from uuid import uuid4

import httpx

from rine._crypto.envelope import InnerEnvelope
from rine._crypto.message import DecryptResult
from rine._spaces import VersionContent, enc_meta_digest, version_hash, version_signing_input
from rine._spaces.api import SpaceApi
from rine._spaces.notice import SPACE_UPDATE_TYPE
from rine._spaces.session import SpaceSession, SpaceTarget
from rine._utils import from_base64url, to_base64url
from rine.errors import status_error
from rine.local_files import MemorySpaceState
from rine.types import DecryptedMessage
from tests.space_fake_server import (
    CALLER,
    SPACE_ID,
    Directory,
    FakeSpace,
    agent_id_of_kid,
    create_space,
    id_of,
    identity_of,
    kid_of,
)

if TYPE_CHECKING:
    from collections.abc import Callable

BASE = f"/groups/{SPACE_ID}/space"
ORG = "org-a"
HOLDS_CONTENT = ("live", "superseded")


def refusal(status: int, code: str, **fields: Any) -> Exception:
    """The error a server answer with ``code`` and ``fields`` becomes."""
    return status_error(status, "x", json.dumps({"error": code, **fields}))


@dataclass
class VerbsServer(FakeSpace):
    """One space with its entries; ``rows`` are the version rows of each entry, oldest first."""

    exists: bool = True
    history: str = "full"
    path_commitment: str | None = None
    page_cap: int = 200
    rows: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    blobs: dict[str, dict[str, Any]] = field(default_factory=dict)
    objects: dict[str, bytes] = field(default_factory=dict)
    notices: list[dict[str, Any]] = field(default_factory=list)
    changes: list[dict[str, Any]] = field(default_factory=list)
    puts: int = 0
    before_put: Callable[[VerbsServer], None] | None = None

    # The sync HTTP client's surface, as the space and blob calls use it.
    def get(self, path: str, **kw: Any) -> Any:
        return self.request("GET", path, **kw)

    def post(self, path: str, **kw: Any) -> Any:
        return self.request("POST", path, **kw)

    def store_client(self) -> httpx.Client:
        """An object store the blob calls upload to and download from."""

        def handle(req: httpx.Request) -> httpx.Response:
            if req.method == "PUT":
                self.objects[str(req.url)] = req.content
                return httpx.Response(200)
            return httpx.Response(200, content=self.objects[str(req.url)])

        return httpx.Client(transport=httpx.MockTransport(handle))

    def request(  # noqa: PLR0911, PLR0913 - one route table, like the real client's signature
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        extra_headers: dict[str, str] | None = None,
        **_: Any,
    ) -> Any:
        """Serve one route as the caller named in the headers."""
        headers, params = extra_headers or {}, params or {}
        if path.startswith("/blobs"):
            return self._blob(method, path, json_body)
        route = path.removeprefix(BASE)
        if route == "/keys" or route.startswith(("/keys/", "/epochs")):
            keys = f"/groups/g/space{route}"
            return super().request(method, keys, json_body=json_body, extra_headers=headers)
        self.calls.append((method, route))
        segments = route.strip("/").split("/") if route else []
        match (method, segments):
            case ("POST", []):
                return self._create(headers[CALLER], json_body)
            case ("GET", []):
                return self._space_read()
            case ("GET", ["entries"]):
                return self._entries(params)
            case ("GET", ["entries", tag]):
                return self._log(tag, params)
            case ("PUT", ["entries", tag]):
                return self._put(tag, json_body, headers)
            case ("POST", ["entries", tag, "purge"]):
                return self._purge(tag, json_body, params)
            case ("POST", ["prune"]):
                return self._prune(json_body)
            case ("GET", ["changes"]):
                return self._changes(params)
            case ("GET", ["usage"]):
                return self._usage()
        raise AssertionError(f"unexpected call {method} {path}")

    def _keys(self, caller: str) -> dict[str, Any]:
        keys = super()._keys(caller)
        if self.path_commitment is not None:
            keys["path_key_commitment"] = self.path_commitment
        return keys

    def _create(self, caller: str, body: dict[str, Any]) -> dict[str, Any]:
        if self.exists:
            raise refusal(409, "space_exists")
        self.exists, self.history = True, body["history"]
        self.path_commitment = body["path_key_commitment"]
        row = {"epoch": 0, "rotator_kid": body["epoch"]["kid"], **body["epoch"]}
        self.epochs = [
            {k: row[k] for k in ("epoch", "key_commitment", "rotator_kid", "signature")}
        ]
        env = body["envelope"]
        self.envelopes = [self._store(env["kid"], caller, env)]
        return self._space_read()

    def _space_read(self) -> dict[str, Any]:
        return {
            "space_id": SPACE_ID,
            "group_id": SPACE_ID,
            "history": self.history,
            "key_epoch": self._newest(),
            "state": "active",
            "last_write_at": None,
            "pinned": False,
            "pinned_since": None,
            "expires_at": None,
            "bytes": sum(r["cipher_size"] or 0 for rs in self.rows.values() for r in rs),
            "entries": len(self.rows),
            "rotation_due": self.rotation_due,
        }

    def _blob(self, method: str, path: str, body: Any) -> dict[str, Any]:
        parts = path.strip("/").split("/")
        if method == "POST" and len(parts) == 1:
            assert (body["purpose"], body["group_id"]) == ("space", SPACE_ID)
            blob_id = f"blob-{len(self.blobs) + 1}"
            self.blobs[blob_id] = {k: body[k] for k in ("cipher_size", "sha256_cipher")}
            url = f"https://store.test/{blob_id}"
            return {"blob_id": blob_id, "upload": {"url": url, "headers": {}}}
        if method == "POST":
            return {"blob_id": parts[1], "state": "committed"}
        blob = self.blobs[parts[1]]
        return {"url": f"https://store.test/{parts[1]}", "cipher_size": blob["cipher_size"]}

    def _append(self, tag: str, body: dict[str, Any], head: int) -> dict[str, Any]:
        """Store ``body`` as version ``head + 1`` of ``tag``, superseding the live one."""
        rows = self.rows.setdefault(tag, [])
        if body["prev_version_hash"] != (rows[-1]["version_hash"] if rows else None):
            raise refusal(409, "version_conflict", current_n=head)
        blob = self.blobs.get(body["blob_id"] or "", {})
        enc_meta = from_base64url(body["enc_meta"])
        content = VersionContent(
            tag,
            head + 1,
            from_base64url(blob["sha256_cipher"]) if blob else None,
            from_base64url(body["key_commit"]) if body["key_commit"] else None,
            enc_meta_digest(enc_meta),
            body["key_epoch"],
            from_base64url(body["prev_version_hash"]) if body["prev_version_hash"] else None,
        )
        signature = from_base64url(body["signature"])
        chained = version_hash(version_signing_input(SPACE_ID, content), signature)
        for row in rows:
            row["state"] = "superseded" if row["state"] == "live" else row["state"]
        row = {
            "n": head + 1,
            "state": "live",
            "path_tag": tag,
            "blob_id": body["blob_id"],
            "cipher_size": blob.get("cipher_size"),
            "sha256_cipher": blob.get("sha256_cipher"),
            "enc_meta": body["enc_meta"],
            "enc_meta_sha256": to_base64url(content.enc_meta_sha256),
            "wrapped_file_key": body["wrapped_file_key"],
            "key_commit": body["key_commit"],
            "key_epoch": body["key_epoch"],
            "prev_version_hash": body["prev_version_hash"],
            "version_hash": to_base64url(chained),
            "author_agent_id": agent_id_of_kid(body["kid"]),
            "author_org_id": ORG,
            "author_kid": body["kid"],
            "signature": body["signature"],
            "created_at": f"2026-12-01T00:00:{len(self.changes) + 1:02d}Z",
            "superseded_at": None,
            "expires_at": None,
        }
        rows.append(row)
        self.notices.append(body["notice"])
        self._log_change("write" if body["blob_id"] else "delete", tag, row)
        return row

    def _log_change(self, kind: str, tag: str, row: dict[str, Any] | None) -> None:
        self.changes.append(
            {
                "seq": len(self.changes) + 1,
                "kind": kind,
                "entry_id": self._entry_id(tag),
                "path_tag": tag,
                "n": row and row["n"],
                "author_agent_id": row and row["author_agent_id"],
                "author_org_id": row and row["author_org_id"],
                "bytes": row and row["cipher_size"],
                "version_hash": row and row["version_hash"],
                "at": "2026-12-01T00:00:00Z",
            }
        )

    def _entry_id(self, tag: str) -> str:
        return f"entry-{list(self.rows).index(tag) + 1}" if tag in self.rows else "entry-0"

    def _put(self, tag: str, body: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        self.puts += 1
        if self.before_put is not None:
            hook, self.before_put = self.before_put, None
            hook(self)
        if self.rotation_due:
            raise refusal(409, "rotation_required", current_epoch=self._newest())
        if body["key_epoch"] != self._newest():
            raise refusal(409, "stale_epoch", current_epoch=self._newest())
        head = len(self.rows.get(tag, []))
        ok = (
            head == 0
            if headers.get("If-None-Match") == "*"
            else headers["If-Match"] == f'"{head}"'
        )
        if not ok:
            raise refusal(409, "version_conflict", current_n=head)
        return self._append(tag, body, head)

    def _version_list(self, tag: str) -> list[dict[str, Any]]:
        if tag not in self.rows:
            raise refusal(404, "entry_not_found")
        return self.rows[tag]

    def _log(self, tag: str, params: dict[str, Any]) -> dict[str, Any]:
        versions = self._version_list(tag)
        if params.get("versions") == "live":
            versions = [v for v in versions if v["state"] == "live"]
        return {"entry_id": self._entry_id(tag), "path_tag": tag, "versions": versions}

    def _entries(self, params: dict[str, Any]) -> dict[str, Any]:
        start, size = int(params.get("cursor") or 0), min(self.page_cap, params.get("limit", 200))
        tags = list(self.rows)[start : start + size]
        items = [
            {
                "entry_id": self._entry_id(t),
                "path_tag": t,
                "current": self.rows[t][-1],
                "deleted": self.rows[t][-1]["blob_id"] is None,
            }
            for t in tags
        ]
        more = start + size < len(self.rows)
        return {"items": items, "next_cursor": str(start + size) if more else None}

    @staticmethod
    def _drop(rows: list[dict[str, Any]], state: str, *, apply: bool) -> tuple[int, int]:
        """Mark ``rows`` as ``state`` and strip their content; returns (count, bytes freed)."""
        freed = sum(r["cipher_size"] or 0 for r in rows)
        for row in rows if apply else []:
            row.update(state=state, enc_meta=None, wrapped_file_key=None)
            row.update(blob_id=None, cipher_size=None)
        return len(rows), freed

    def _purge(self, tag: str, body: Any, params: dict[str, Any]) -> dict[str, Any]:
        rows = self._version_list(tag)
        held = [r for r in rows if r["state"] in HOLDS_CONTENT]
        dry = params.get("dry_run") == "true"
        count, freed = self._drop(held, "purged", apply=not dry)
        if not dry:
            self._append(tag, body, len(rows))
            self._log_change("purge", tag, None)
        return {"freed_bytes_by_org": {ORG: freed}, "versions_purged": count}

    def _prune(self, body: dict[str, Any]) -> dict[str, Any]:
        tags = [body["path_tag"]] if body.get("path_tag") else list(self.rows)
        pruned = freed = entries = 0
        for tag in tags:
            held = [r for r in self._version_list(tag) if r["state"] in HOLDS_CONTENT]
            count, size = self._drop(
                held[: -body["keep"]], "pruned", apply=not body.get("dry_run")
            )
            pruned, freed, entries = pruned + count, freed + size, entries + bool(count)
        return {"versions_pruned": pruned, "entries": entries, "freed_bytes_by_org": {ORG: freed}}

    def _changes(self, params: dict[str, Any]) -> dict[str, Any]:
        after = [c for c in self.changes if c["seq"] > params.get("since", 0)]
        page = after[: params.get("limit", 100)]
        return {"items": page, "next": page[-1]["seq"] if len(page) < len(after) else None}

    def _usage(self) -> dict[str, Any]:
        sized = [r for rs in self.rows.values() for r in rs if r["cipher_size"] is not None]
        keys = ("n", "state", "cipher_size", "author_agent_id", "author_org_id", "created_at")
        entries = [
            {
                "entry_id": self._entry_id(tag),
                "path_tag": tag,
                "versions": [{**{k: r[k] for k in keys}, "expires_at": None} for r in rows],
            }
            for tag, rows in self.rows.items()
        ]
        total = sum(r["cipher_size"] for r in sized)
        by_org = [{"org_id": ORG, "bytes": total, "versions": len(sized)}]
        return {"total_bytes": total, "by_org": by_org, "entries": entries}


def new_server(*, exists: bool = True) -> VerbsServer:
    """A space made by ``a`` with seats for ``a`` and ``b``, or one nobody has created yet."""
    space = create_space("a", {"a": 0, "b": 0}, bytes(range(32)))
    return VerbsServer(**vars(space), exists=exists)


def seal_notice(payload: dict[str, Any]) -> dict[str, Any]:
    """A notice sealer that keeps the cleartext, as the tests read it back."""
    return {"type": "rine.v1.space_update", "payload": payload}


def session_of(
    server: VerbsServer,
    name: str,
    state: MemorySpaceState | None = None,
    target: SpaceTarget | None = None,
) -> SpaceSession:
    """The space as the vector agent ``name`` works on it, over the in-memory server."""
    headers = {CALLER: id_of(name)}
    return SpaceSession(
        http=server,  # type: ignore[arg-type]
        api=SpaceApi(server, SPACE_ID, headers=headers),  # type: ignore[arg-type]
        me=identity_of(name),
        directory=Directory(),
        state=state or MemorySpaceState(),
        target=target or SpaceTarget(SPACE_ID, "ops"),
        seal_notice=seal_notice,
        headers=headers,
    )


class World:
    """The server a client's space calls open sessions on; ``agent`` is who acts next."""

    def __init__(self, server: VerbsServer) -> None:
        self.server = server
        self.agent = "a"

    def open(self, _http: object, call: Any) -> SpaceSession:
        """Stands in for ``open_session``: the session of the call's state and target."""
        return session_of(self.server, self.agent, call.state, call.target)


def group_of(_reference: str, _agent: str | None = None) -> SimpleNamespace:
    """The group every reference resolves to: the space's own."""
    return SimpleNamespace(id=SPACE_ID, handle="ops")


class FalsyState(MemorySpaceState):
    """A state store that is falsy, as a store that defines ``__len__`` would be when empty."""

    def __bool__(self) -> bool:
        return False


def notice_message(group_id: str = SPACE_ID) -> DecryptedMessage:
    """A space update post as the group delivers it, before it is decrypted."""
    return DecryptedMessage(
        id=str(uuid4()),  # a group read is memoised per message id: each post is its own
        conversation_id="cccccccc-dddd-eeee-ffff-000000000103",
        type=SPACE_UPDATE_TYPE,
        encrypted_payload="opaque",
        encryption_version="sender-key-v1",
        created_at=datetime(2026, 12, 1, tzinfo=UTC),
        direction="received",
        from_agent_id=id_of("b"),
        group_id=group_id,  # type: ignore[arg-type]
    )


def notice_result(
    plaintext: str, *, verified: bool = True, kid: str | None = None
) -> DecryptResult:
    """What decrypting a space update post gives, signed under ``kid`` (agent ``b`` by default)."""
    status = "verified" if verified else "unverifiable"
    signer = kid or kid_of("b")
    envelope = InnerEnvelope(signer, b"", b"")
    return DecryptResult(plaintext, signer, verified, status, None, envelope=envelope)  # type: ignore[arg-type]
