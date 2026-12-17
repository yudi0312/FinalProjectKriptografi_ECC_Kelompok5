import re
import unittest

from app import ORIGIN, create_app
from election_service import LAB_SCENARIOS, VOTERS
from voting import DEMO_CHOICES


class AppIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.client = self.app.test_client()
        self.csrf_token = self._fetch_csrf_token()

    def _fetch_csrf_token(self) -> str:
        response = self.client.get("/", base_url=ORIGIN)
        self.assertEqual(response.status_code, 200)
        match = re.search(r'<meta name="csrf-token" content="([^"]+)">', response.get_data(as_text=True))
        self.assertIsNotNone(match, "CSRF token meta tag tidak ditemukan.")
        return match.group(1)

    def _post_json(self, path: str, payload: dict, *, headers: dict | None = None, base_url: str = ORIGIN):
        req_headers = {
            "Origin": ORIGIN,
            "X-CSRF-Token": self.csrf_token,
        }
        if headers is not None:
            req_headers.update(headers)
        return self.client.post(path, json=payload, headers=req_headers, base_url=base_url)

    def test_full_election_lifecycle(self):
        res = self.client.get("/api/election", base_url=ORIGIN)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["state"], "NOT_STARTED")
        self.assertIsNone(data["election_id"])
        self.assertEqual(data["accepted"], 0)

        res = self._post_json("/api/election/start", {})
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["state"], "VOTING_OPEN")
        election_id = data["election_id"]
        self.assertIsNotNone(election_id)

        for idx, (voter, candidate) in enumerate(zip(VOTERS, DEMO_CHOICES, strict=True), start=1):
            res = self._post_json(
                "/api/election/votes",
                {"election_id": election_id, "voter_id": voter, "candidate": candidate},
            )
            self.assertEqual(res.status_code, 201)
            data = res.get_json()
            self.assertEqual(data["accepted"], idx)
            self.assertEqual(len(data["ballots"]), idx)
            recorded = data["ballots"][-1]
            self.assertEqual(recorded["voter_id"], voter)
            self.assertEqual(set(recorded.keys()), {"voter_id", "c1", "c2", "digest", "signature"})
            expected_state = "READY_FOR_TALLY" if idx == len(VOTERS) else "VOTING_OPEN"
            self.assertEqual(data["state"], expected_state)

        res = self._post_json("/api/election/tally", {"election_id": election_id})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["state"], "COMPLETED")
        self.assertEqual(data["result"]["a"], 3)
        self.assertEqual(data["result"]["b"], 2)
        self.assertEqual(data["result"]["total"], 5)
        self.assertEqual(data["result"]["winner"], "A")
        decrypted = data["result"]["decrypted"]
        self.assertFalse(decrypted["identity"])
        self.assertEqual(len(decrypted["x"]), 64)
        self.assertEqual(len(decrypted["y"]), 64)

        res = self._post_json(
            "/api/election/reset",
            {"election_id": election_id, "revision": data["revision"], "confirm": True},
        )
        self.assertEqual(res.status_code, 200)
        reset_data = res.get_json()
        self.assertEqual(reset_data["state"], "VOTING_OPEN")
        self.assertNotEqual(reset_data["election_id"], election_id)
        self.assertEqual(reset_data["accepted"], 0)
        self.assertEqual(reset_data["ballots"], [])
        self.assertIsNone(reset_data["result"])

    def test_demo_from_not_started_and_replacing_active_session(self):
        res = self._post_json("/api/election/demo", {"election_id": None, "revision": 0})
        self.assertEqual(res.status_code, 200)
        first_demo = res.get_json()
        self.assertEqual(first_demo["state"], "COMPLETED")
        self.assertEqual(first_demo["accepted"], len(VOTERS))
        self.assertEqual(first_demo["result"]["a"], 3)
        self.assertEqual(first_demo["result"]["b"], 2)

        res = self._post_json(
            "/api/election/demo",
            {"election_id": first_demo["election_id"], "revision": first_demo["revision"], "confirm": False},
        )
        self.assertEqual(res.status_code, 409)
        self.assertEqual(res.get_json()["error"]["code"], "STATE_CONFLICT")

        res = self._post_json(
            "/api/election/demo",
            {"election_id": first_demo["election_id"], "revision": first_demo["revision"], "confirm": True},
        )
        self.assertEqual(res.status_code, 200)
        second_demo = res.get_json()
        self.assertEqual(second_demo["state"], "COMPLETED")
        self.assertNotEqual(second_demo["election_id"], first_demo["election_id"])

    def test_all_security_lab_scenarios_pass(self):
        for scenario in LAB_SCENARIOS:
            with self.subTest(scenario=scenario):
                res = self._post_json("/api/lab", {"scenario": scenario})
                self.assertEqual(res.status_code, 200)
                data = res.get_json()
                self.assertEqual(data["scenario"], scenario)
                self.assertTrue(data["passed"])
                if scenario == "malformed-vote":
                    self.assertEqual(data["expected"], "GAGAL SAAT TALLY")
                    self.assertEqual(data["actual"], "GAGAL SAAT TALLY")
                    self.assertEqual(data["verification"], "VALID")
                    self.assertEqual(data["before"], 0)
                    self.assertEqual(data["after"], 1)
                    self.assertIn("Zero-Knowledge Proof", data["reason"])

    def test_rejects_disallowed_host_header(self):
        for bad_base_url in ("http://localhost:5000", "http://evil.example"):
            with self.subTest(base_url=bad_base_url):
                res = self.client.get("/api/election", base_url=bad_base_url)
                self.assertEqual(res.status_code, 403)
                self.assertEqual(res.get_json()["error"]["code"], "HOST")

    def test_rejects_missing_or_invalid_csrf_and_origin(self):
        res = self.client.post(
            "/api/election/start",
            json={},
            headers={"Origin": ORIGIN},
            base_url=ORIGIN,
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.get_json()["error"]["code"], "ORIGIN")

        res = self._post_json("/api/election/start", {}, headers={"X-CSRF-Token": "invalid-token"})
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.get_json()["error"]["code"], "ORIGIN")

        res = self._post_json("/api/election/start", {}, headers={"Origin": "http://evil.example"})
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.get_json()["error"]["code"], "ORIGIN")

    def test_rejects_non_json_content_type(self):
        res = self.client.post(
            "/api/election/start",
            data="plain-text",
            content_type="text/plain",
            headers={"Origin": ORIGIN, "X-CSRF-Token": self.csrf_token},
            base_url=ORIGIN,
        )
        self.assertEqual(res.status_code, 415)
        self.assertEqual(res.get_json()["error"]["code"], "MEDIA_TYPE")

    def test_security_headers_present(self):
        for path in ("/", "/api/election"):
            with self.subTest(path=path):
                res = self.client.get(path, base_url=ORIGIN)
                self.assertEqual(res.status_code, 200)
                self.assertIn("default-src 'self'", res.headers.get("Content-Security-Policy", ""))
                self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(res.headers.get("Referrer-Policy"), "no-referrer")
                self.assertEqual(res.headers.get("Cache-Control"), "no-store")

    def test_double_voting_and_stale_revision_reset_return_409(self):
        started = self._post_json("/api/election/start", {}).get_json()
        election_id = started["election_id"]
        stale_revision = started["revision"]

        res = self._post_json(
            "/api/election/votes",
            {"election_id": election_id, "voter_id": "P01", "candidate": "A"},
        )
        self.assertEqual(res.status_code, 201)

        dup = self._post_json(
            "/api/election/votes",
            {"election_id": election_id, "voter_id": "P01", "candidate": "B"},
        )
        self.assertEqual(dup.status_code, 409)
        self.assertEqual(dup.get_json()["error"]["code"], "STATE_CONFLICT")

        snapshot = self.client.get("/api/election", base_url=ORIGIN).get_json()
        self.assertEqual(snapshot["accepted"], 1)
        self.assertEqual(snapshot["rejected"], 1)

        stale_reset = self._post_json(
            "/api/election/reset",
            {"election_id": election_id, "revision": stale_revision, "confirm": True},
        )
        self.assertEqual(stale_reset.status_code, 409)
        self.assertEqual(stale_reset.get_json()["error"]["code"], "STATE_CONFLICT")


if __name__ == "__main__":
    unittest.main()
