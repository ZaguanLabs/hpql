"""Live end-to-end test for sync + asyncio Python SDK against `hpqld`."""

import asyncio
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hpql import AsyncHpqlClient, HpqlClient


SEARCH = {"column": "embedding", "limit": 1, "inputs": [{"id": "p", "vector": [1, 0, 0]}]}


HYBRID = dict(SEARCH, lexical={"column": "name"},
              inputs=[dict(SEARCH["inputs"][0], text="Guitar")])


def run_sync(socket_path: str, password: str) -> None:
    with HpqlClient.connect(
        socket_path=socket_path,
        username="root",
        password=password,
        database="giggin",
    ) as client:
        client.ping()
        assert client.estimate_search("products", SEARCH)["work_per_input"] == 6
        plan = client.estimate_search("products", HYBRID)
        assert plan["cold_work_lower_bound"] == plan["eligible_text_bytes"] + 6
        assert client.search("products", HYBRID)["scope_admitted"]
        assert client.search("products", SEARCH)["results"][0]["hits"][0]["id"] == 1
        users = client.query_rows(
            "GET users WHERE email = $email SELECT id, name, orders(WHERE status = 'paid') { id, total_cents };",
            {"email": "stig@giggin.es"},
        )
        assert len(users) == 1
        assert users[0]["name"] == "Stig"
        assert users[0]["orders"] == [[10, 4500]]

        hits = client.query_rows(
            "GET products NEAR(embedding, $vec, LIMIT 1) SELECT id, name, _distance;",
            {"vec": [0.98, 0.02, 0.0]},
        )
        assert len(hits) == 1
        assert hits[0]["name"] == "Acoustic Guitar"


async def run_async(socket_path: str, password: str) -> None:
    async with await AsyncHpqlClient.connect(
        socket_path=socket_path,
        username="root",
        password=password,
        database="giggin",
    ) as client:
        await client.ping()
        assert (await client.estimate_search("products", SEARCH))["rows"] == 2
        plan = await client.estimate_search("products", HYBRID)
        assert plan["lexical_work_lower_bound"] == 0
        assert plan["cache_admission"] == "hit"
        result = await client.search("products", SEARCH)
        assert result["results"][0]["hits"][0]["id"] == 1
        rows = await client.query_rows(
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
