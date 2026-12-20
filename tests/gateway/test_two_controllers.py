"""Control handover through the gateway HTTP boundary using synthetic actors and keys."""

import json

from conftest import RUN_TOKEN, write_secret_digest
from gateway.audit_chain import verify
from test_bench_ready import rotating_gateway
from test_gateway_auth import _http

FIRST = "synthetic-hub-a/job-a"
SECOND = "synthetic-hub-b/job-b"


def call(post, token, actor, name, arguments=None):
    return post({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": name, "arguments": arguments or {}}},
                token, actor)


def outcome(post, token, actor, name, arguments=None):
    status, result = call(post, token, actor, name, arguments)
    assert status == 200
    return result["result"]["structuredContent"]


def test_two_actors_with_a_shared_key_cannot_lease_at_the_same_time(fake_env):
    gw = fake_env["gateway"]
    server, post = _http(gw)
    try:
        first = outcome(post, RUN_TOKEN, FIRST, "lease_acquire")
        assert first["ok"] and first["holder"] == f"circle-hub/{FIRST}"

        refused = outcome(post, RUN_TOKEN, SECOND, "lease_acquire")
        assert refused["ok"] is False and refused["reached_device"] is False
        occupied = outcome(post, RUN_TOKEN, SECOND, "lease_status")
        assert occupied["leased"] and occupied["holder"] == first["holder"]
        assert "lease_id" not in occupied and "token" not in occupied

        lease = {"lease_id": first["lease_id"], "token": first["token"]}
        stolen_release = outcome(post, RUN_TOKEN, SECOND, "lease_release", lease)
        assert stolen_release["ok"] is False
        assert outcome(post, RUN_TOKEN, FIRST, "lease_release", lease)["released"]

        # With the shared key the other actor can acquire once the bed is free.
        second = outcome(post, RUN_TOKEN, SECOND, "lease_acquire")
        assert second["ok"] and second["holder"] == f"circle-hub/{SECOND}"
        assert second["token"] > first["token"] and second["lease_id"] != first["lease_id"]

        assert verify(gw.audit_path)["ok"]
        events = [json.loads(line) for line in gw.audit_path.read_text().splitlines()]
        acquisitions = [(row["subject"], row["lease_id"]) for row in events
                        if row["event"] == "lease_acquired"]
        assert acquisitions == [(first["holder"], first["lease_id"]),
                                (second["holder"], second["lease_id"])]
    finally:
        server.shutdown()
        server.server_close()


def test_control_handover_keeps_a_displaced_controllers_live_lease_until_expiry(fake_env, tmp_path):
    gw, previous = rotating_gateway(fake_env, tmp_path)
    server, post = _http(gw)
    next_key = "synthetic-replacement-run-key"
    try:
        first = outcome(post, RUN_TOKEN, FIRST, "lease_acquire")
        assert first["ok"]

        write_secret_digest(previous, RUN_TOKEN)
        write_secret_digest(fake_env["secret_file"], next_key)
        # Rotation admits the new key but cannot end a lease held by another actor.
        overlap = outcome(post, next_key, SECOND, "lease_acquire")
        assert overlap["ok"] is False and overlap["reached_device"] is False

        previous.unlink()
        assert call(post, RUN_TOKEN, FIRST, "lease_acquire")[0] == 401
        refused = outcome(post, next_key, SECOND, "lease_acquire")
        assert refused["ok"] is False and refused["reached_device"] is False
        occupied = outcome(post, next_key, SECOND, "lease_status")
        assert occupied["leased"] and occupied["holder"] == first["holder"]
        assert "lease_id" not in occupied and "token" not in occupied

        gw.state.expire_now_for_tests()
        second = outcome(post, next_key, SECOND, "lease_acquire")
        assert second["ok"] and second["holder"] == f"circle-hub/{SECOND}"
        assert second["token"] > first["token"] and second["lease_id"] != first["lease_id"]
        assert call(post, RUN_TOKEN, FIRST, "lease_status")[0] == 401
    finally:
        server.shutdown()
        server.server_close()
