import subprocess
import sys
import unittest
from dataclasses import replace
from itertools import product
from pathlib import Path
from uuid import uuid4

from Crypto.PublicKey import ECC

from voting import (
    CURVE,
    GENERATOR,
    P256_ORDER,
    VOTER_COUNT,
    BallotBox,
    SignedBallot,
    encrypt_vote,
    sign_ballot,
    tally_votes,
)


class VotingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.election_key = ECC.generate(curve=CURVE)
        cls.voter_keys = {
            f"P{number:02}": ECC.generate(curve=CURVE)
            for number in range(1, VOTER_COUNT + 1)
        }

    def setUp(self):
        self.election_id = uuid4()
        self.public_keys = {voter: key.public_key() for voter, key in self.voter_keys.items()}
        self.box = BallotBox(self.election_id, self.public_keys)
        self.ballot = self.make_ballot(self.election_id, "P01", "A")

    def make_ballot(self, election_id, voter_id, choice):
        ciphertext = encrypt_vote(choice, self.election_key.pointQ)
        return sign_ballot(SignedBallot(election_id, voter_id, ciphertext), self.voter_keys[voter_id])

    def assert_rejected(self, ballot, message):
        accepted_before = dict(self.box.accepted)
        with self.assertRaisesRegex(ValueError, message):
            self.box.submit(ballot)
        self.assertEqual(self.box.accepted, accepted_before)

    def test_tally_matches_all_vote_combinations(self):
        for choices in product("AB", repeat=VOTER_COUNT):
            with self.subTest(choices="".join(choices)):
                election_id = uuid4()
                box = BallotBox(election_id, self.public_keys)
                for voter_id, choice in zip(self.voter_keys, choices, strict=True):
                    box.submit(self.make_ballot(election_id, voter_id, choice))

                self.assertEqual(len(box.accepted), VOTER_COUNT)
                result = tally_votes(list(box.accepted.values()), self.election_key.d)
                self.assertEqual(result, (choices.count("A"), choices.count("B")))

    def test_rejects_changes_to_either_ciphertext_point(self):
        first, second = self.ballot.ciphertext
        altered_ciphertexts = {
            "C1": (first + GENERATOR, second),
            "C2": (first, second + GENERATOR),
        }
        for point, ciphertext in altered_ciphertexts.items():
            with self.subTest(point=point):
                self.assert_rejected(
                    replace(self.ballot, ciphertext=ciphertext),
                    "Tanda tangan ECDSA tidak valid",
                )

    def test_rejects_wrong_signing_key(self):
        signed_by_p02 = sign_ballot(self.ballot, self.voter_keys["P02"])
        self.assert_rejected(signed_by_p02, "Tanda tangan ECDSA tidak valid")

    def test_rejects_unregistered_voter(self):
        unregistered = replace(self.ballot, voter_id="P99")
        ballot = sign_ballot(unregistered, ECC.generate(curve=CURVE))
        self.assert_rejected(ballot, "Pemilih tidak terdaftar")

    def test_rejects_ballot_from_another_election(self):
        ballot = self.make_ballot(uuid4(), "P01", "A")
        self.assert_rejected(ballot, "Surat suara berasal dari pemilihan lain")

    def test_rejects_resubmitted_ballot(self):
        self.box.submit(self.ballot)
        self.assertEqual(len(self.box.accepted), 1)
        self.assert_rejected(self.ballot, "Pemilih sudah mengirim suara")

    def test_probabilistic_encryption_ind_cpa(self):
        ct1 = encrypt_vote("A", self.election_key.pointQ)
        ct2 = encrypt_vote("A", self.election_key.pointQ)
        self.assertNotEqual(ct1, ct2)
        self.assertNotEqual(ct1[0], ct2[0])
        self.assertNotEqual(ct1[1], ct2[1])

    def test_rejects_point_at_infinity_c1(self):
        _, second = self.ballot.ciphertext
        invalid_ballot = replace(self.ballot, ciphertext=(GENERATOR.point_at_infinity(), second))
        self.assert_rejected(invalid_ballot, "C1 tidak boleh berupa titik identitas")

    def test_rejects_invalid_signature_length(self):
        for bad_signature in (b"", b"\x00" * 63, b"\x00" * 65):
            with self.subTest(length=len(bad_signature)):
                self.assert_rejected(
                    replace(self.ballot, signature=bad_signature),
                    "Tanda tangan ECDSA harus berupa 64 byte",
                )

    def test_rejects_invalid_voter_id_format(self):
        for invalid_id in ("P1", "P100", "X01"):
            with self.subTest(voter_id=invalid_id):
                self.assert_rejected(
                    replace(self.ballot, voter_id=invalid_id),
                    "ID pemilih harus berupa P diikuti dua digit ASCII",
                )

    def test_detects_malformed_plaintext_at_tally(self):
        ephemeral = ECC.generate(curve=CURVE)
        malformed_ciphertext = (
            ephemeral.pointQ,
            GENERATOR * 5 + self.election_key.pointQ * ephemeral.d,
        )
        malformed_ballot = sign_ballot(
            SignedBallot(self.election_id, "P01", malformed_ciphertext),
            self.voter_keys["P01"],
        )
        self.box.submit(malformed_ballot)
        self.assertEqual(len(self.box), 1)
        with self.assertRaisesRegex(ValueError, "Hasil dekripsi berada di luar rentang jumlah suara."):
            tally_votes(self.box.ciphertexts(), self.election_key.d)

    def test_rejects_out_of_range_private_scalar(self):
        ballots = [self.ballot.ciphertext]
        for bad_scalar in (0, -1, P256_ORDER, P256_ORDER + 1):
            with self.subTest(scalar=bad_scalar):
                with self.assertRaisesRegex(ValueError, "Skalar privat berada di luar rentang P-256"):
                    tally_votes(ballots, bad_scalar)


class DemoTests(unittest.TestCase):
    def test_demo_reports_rejections_and_tally(self):
        script = Path(__file__).with_name("voting.py")
        for options in ((), ("--detail",)):
            with self.subTest(options=options):
                result = subprocess.run(
                    [sys.executable, str(script), "--demo", *options],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("C2 diubah | Tanda tangan ECDSA tidak valid.", result.stdout)
                self.assertIn("P01 dikirim ulang | Pemilih sudah mengirim suara.", result.stdout)
                self.assertEqual(result.stdout.count("DITERIMA"), VOTER_COUNT)
                self.assertEqual(result.stdout.count("DITOLAK"), 2)
                self.assertIn("Kandidat A: 3 suara   Kandidat B: 2 suara", result.stdout)
                if options:
                    self.assertIn("S - dR = 3G", result.stdout)


if __name__ == "__main__":
    unittest.main()
