"""Live end-to-end test for sync + asyncio Python SDK against `hpqld`."""

import asyncio
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hpql import AsyncHpqlClient, AsyncHpqlPool, HpqlClient, HpqlPool


SEARCH = {"column": "embedding", "limit": 1, "inputs": [{"id": "p", "vector": [1, 0, 0]}]}


HYBRID = dict(SEARCH, lexical={"column": "name"},
              inputs=[dict(SEARCH["inputs"][0], text="Guitar")])


def run_sync(socket_path: str, password: str) -> None:
    with HpqlPool(
        max_connections=4,
        socket_path=socket_path,
        username="root",
        password=password,
        database="giggin",
    ) as pool:
        health = pool.health(metrics=True)
        assert health["ready"] is True
        assert health["metrics"]["max_connections"] > 0
        assert pool.estimate_search("products", SEARCH)["work_per_input"] == 6
        plan = pool.estimate_search("products", HYBRID)
        assert plan["cold_work_lower_bound"] == plan["eligible_text_bytes"] + 6
        assert pool.search("products", HYBRID)["scope_admitted"]
        assert pool.search("products", SEARCH)["results"][0]["hits"][0]["id"] == 1
        assert pool.bulk_insert(
            "users",
            [{"id": 100, "email": "pybulk@giggin.es", "name": "Py Bulk"}],
        ) == 1
        with pool.transaction() as tx:
            tx.query("DELETE users WHERE id = 100;")
        assert pool.query_rows("GET users WHERE id = 100 SELECT id;") == []
        users = pool.query_rows(
            "GET users WHERE email = $email SELECT id, name, orders(WHERE status = 'paid') { id, total_cents };",
            {"email": "stig@giggin.es"},
        )
        assert len(users) == 1
        assert users[0]["name"] == "Stig"
        assert users[0]["orders"] == [[10, 4500]]

        hits = pool.query_rows(
            "GET products NEAR(embedding, $vec, LIMIT 1) SELECT id, name, _distance;",
            {"vec": [0.98, 0.02, 0.0]},
        )
        assert len(hits) == 1
        assert hits[0]["name"] == "Acoustic Guitar"


async def run_async(socket_path: str, password: str) -> None:
    async with AsyncHpqlPool(
        max_connections=4,
        socket_path=socket_path,
        username="root",
        password=password,
        database="giggin",
    ) as pool:
        health = await pool.health(metrics=False)
        assert health["ready"] is True
        assert (await pool.estimate_search("products", SEARCH))["rows"] == 2
        plan = await pool.estimate_search("products", HYBRID)
        assert plan["lexical_work_lower_bound"] == 0
        assert plan["cache_admission"] == "hit"
        first = await pool.search("products", SEARCH)
        second = await pool.search("products", SEARCH)
        assert first["results"][0]["hits"][0]["id"] == 1
        assert second["results"] == first["results"]
        assert await pool.bulk_insert(
            "users",
            [{"id": 101, "email": "pyasync@giggin.es", "name": "Py Async"}],
        ) == 1
        async with pool.transaction() as tx:
            await tx.query("DELETE users WHERE id = 101;")
        assert await pool.query_rows("GET users WHERE id = 101 SELECT id;") == []
        rows = await pool.query_rows(
            "GET users WHERE email = $email SELECT id, name;",
            {"email": "stig@giggin.es"},
        )
        assert len(rows) == 1
        assert rows[0]["name"] == "Stig"


if __name__ == "__main__":
    sock = os.environ["HPQL_TEST_SOCKET"]
    pw = os.environ.get("HPQL_TEST_PASSWORD", "sdk-test-password")
    run_sync(sock, pw)
    asyncio.run(run_async(sock, pw))
    print("Python SDK E2E test PASSED (sync + asyncio, nested FK + vector)!")
