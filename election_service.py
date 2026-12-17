"""In-memory trusted ballot constructor for the local educational simulator."""

from copy import deepcopy
from dataclasses import dataclass, field, replace
from threading import Lock
from uuid import uuid4

from Crypto.PublicKey import ECC
from Crypto.PublicKey.ECC import EccKey, EccPoint

from voting import (
    CURVE, DEMO_CHOICES, GENERATOR, VOTER_COUNT, BallotBox, SignedBallot,
    encrypt_vote, sign_ballot, tally_details,
)

VOTERS = tuple(f"P{number:02}" for number in range(1, VOTER_COUNT + 1))
LAB_SCENARIOS = ("valid", "tampering", "replay", "signature", "cross-election", "malformed-vote")


class ElectionConflict(ValueError):
    pass


class ElectionInputError(ValueError):
    pass


def public_point(point: EccPoint) -> dict:
    if point.is_point_at_infinity():
        return {"identity": True}
    x, y = point.xy
    return {"identity": False, "x": f"{int(x):064x}", "y": f"{int(y):064x}"}


@dataclass
class Election:
    authority: EccKey
    voters: dict[str, EccKey]
    box: BallotBox
    rejected: int = 0
    latest: dict | None = None
    ballots: list[dict] = field(default_factory=list)
    result: dict | None = None

    @classmethod
    def create(cls):
        authority = ECC.generate(curve=CURVE)
        voters = {voter: ECC.generate(curve=CURVE) for voter in VOTERS}
        box = BallotBox(uuid4(), {voter: key.public_key() for voter, key in voters.items()})
        return cls(authority, voters, box)

    def build(self, voter: str, candidate: str) -> SignedBallot:
        ciphertext = encrypt_vote(candidate, self.authority.pointQ)
        ballot = SignedBallot(self.box.election_id, voter, ciphertext)
        return sign_ballot(ballot, self.voters[voter])

    def accept(self, voter: str, candidate: str) -> None:
        ballot = self.build(voter, candidate)
        proof = {
            "voter_id": voter,
            "c1": public_point(ballot.ciphertext[0]),
            "c2": public_point(ballot.ciphertext[1]),
            "digest": ballot.digest().hexdigest(),
            "signature": ballot.signature.hex(),
            "verification_key": public_point(self.voters[voter].pointQ),
        }
        self.box.submit(ballot)
        self.ballots.append({
            "voter_id": voter,
            "c1": proof["c1"],
            "c2": proof["c2"],
            "digest": proof["digest"],
            "signature": proof["signature"],
        })
        self.latest = {**proof, "verified": True}

    def tally(self) -> None:
        a, b, r, s = tally_details(self.box.ciphertexts(), self.authority.d)
        decrypted_point = public_point(s + -(r * self.authority.d))
        total = a + b
        self.result = {
            "a": a, "b": b, "total": total,
            "percent_a": 100 * a / total, "percent_b": 100 * b / total,
            "winner": "A" if a > b else "B" if b > a else None,
            "r": public_point(r), "s": public_point(s),
            "decrypted": decrypted_point,
        }


class ElectionService:
    def __init__(self):
        self._lock = Lock()
        self._election = None
        self._revision = 0

    def _id(self):
        return str(self._election.box.election_id) if self._election is not None else None

    def _snapshot(self):
        election = self._election
        accepted = election.box.accepted if election is not None else {}
        state = "NOT_STARTED"
        if election is not None:
            if election.result is not None:
                state = "COMPLETED"
            elif len(accepted) == VOTER_COUNT:
                state = "READY_FOR_TALLY"
            else:
                state = "VOTING_OPEN"
        return {
            "state": state, "election_id": self._id(), "revision": self._revision,
            "registered": len(VOTERS), "accepted": len(accepted),
            "rejected": election.rejected if election is not None else 0,
            "voters": [{"id": voter, "voted": voter in accepted} for voter in VOTERS],
            "generator": public_point(GENERATOR),
            "authority_key": public_point(election.authority.pointQ) if election is not None else None,
            "latest": deepcopy(election.latest) if election is not None else None,
            "ballots": deepcopy(election.ballots) if election is not None else [],
            "result": deepcopy(election.result) if election is not None else None,
        }

    def snapshot(self):
        with self._lock:
            return self._snapshot()

    def _require_current(self, election_id):
        if election_id != self._id():
            raise ElectionConflict("Sesi telah berubah. Muat ulang status pemilihan.")

    def _require_revision(self, revision):
        if revision != self._revision:
            raise ElectionConflict("Status pemilihan telah berubah. Konfirmasi kembali.")

    def _replace(self, election):
        self._election = election
        self._revision += 1
        return self._snapshot()

    def start(self):
        with self._lock:
            if self._election is not None:
                raise ElectionConflict("Pemilihan sudah dimulai.")
            return self._replace(Election.create())

    def vote(self, election_id, voter, candidate):
        if voter not in VOTERS or candidate not in ("A", "B"):
            raise ElectionInputError("Pemilih atau kandidat tidak valid.")
        with self._lock:
            self._require_current(election_id)
            election = self._election
            if election is None or election.result is not None:
                raise ElectionConflict("Pemilihan tidak terbuka untuk voting.")
            if voter in election.box.accepted:
                election.rejected += 1
                self._revision += 1
                raise ElectionConflict("Pemilih sudah mengirim suara.")
            election.accept(voter, candidate)
            self._revision += 1
            return self._snapshot()

    def tally(self, election_id):
        with self._lock:
            self._require_current(election_id)
            election = self._election
            if election is None or len(election.box) != VOTER_COUNT:
                raise ElectionConflict("Lima surat suara sah diperlukan sebelum tally.")
            if election.result is None:
                election.tally()
                self._revision += 1
            return self._snapshot()

    def reset(self, election_id, revision, confirm):
        with self._lock:
            self._require_current(election_id)
            self._require_revision(revision)
            if self._election is None or confirm is not True:
                raise ElectionConflict("Reset memerlukan sesi aktif dan konfirmasi.")
            return self._replace(Election.create())

    def demo(self, election_id, revision, confirm=False):
        with self._lock:
            self._require_current(election_id)
            self._require_revision(revision)
            if self._election is not None and confirm is not True:
                raise ElectionConflict("Konfirmasi diperlukan untuk mengganti sesi aktif.")
            demo = Election.create()
            for voter, candidate in zip(VOTERS, DEMO_CHOICES, strict=True):
                demo.accept(voter, candidate)
            demo.tally()
            return self._replace(demo)


def run_lab(scenario: str) -> dict:
    """Run fixed defensive verification fixtures in a disposable election."""
    if scenario not in LAB_SCENARIOS:
        raise ElectionInputError("Skenario Security Lab tidak tersedia.")
    session = Election.create()
    if scenario == "malformed-vote":
        ephemeral = ECC.generate(curve=CURVE)
        malformed_ct = (ephemeral.pointQ, GENERATOR * 5 + session.authority.pointQ * ephemeral.d)
        malformed_ballot = sign_ballot(
            SignedBallot(session.box.election_id, "P01", malformed_ct),
            session.voters["P01"],
        )
        before = len(session.box)
        session.box.submit(malformed_ballot)
        after = len(session.box)
        tally_failed = False
        tally_error = ""
        try:
            tally_details(session.box.ciphertexts(), session.authority.d)
        except ValueError as error:
            tally_failed = True
            tally_error = str(error)
        expected_error = "Hasil dekripsi berada di luar rentang jumlah suara."
        passed = after == before + 1 and tally_failed and tally_error == expected_error
        return {
            "scenario": scenario,
            "expected": "GAGAL SAAT TALLY",
            "actual": "GAGAL SAAT TALLY" if tally_failed else "DITERIMA",
            "reason": (
                f"Ballot 5G diterima kotak suara karena tanda tangan ECDSA P01 sah, namun gagal saat tally: "
                f"{tally_error} Sistem nyata membutuhkan Zero-Knowledge Proof (ZKP) untuk membuktikan "
                "plaintext bernilai 0 atau 1 tanpa membuka pilihan."
            ),
            "before": before,
            "after": after,
            "verification": "VALID",
            "passed": passed,
        }

    ballot = session.build("P01", "A")
    if scenario == "replay":
        session.box.submit(ballot)
    elif scenario == "tampering":
        first, second = ballot.ciphertext
        ballot = replace(ballot, ciphertext=(first, second + GENERATOR))
    elif scenario == "signature":
        ballot = replace(ballot, signature=bytes(len(ballot.signature)))
    elif scenario == "cross-election":
        ballot = Election.create().build("P01", "A")

    expected_reasons = {
        "valid": "Surat suara diterima.",
        "tampering": "Tanda tangan ECDSA tidak valid.",
        "replay": "Pemilih sudah mengirim suara.",
        "signature": "Tanda tangan ECDSA tidak valid.",
        "cross-election": "Surat suara berasal dari pemilihan lain.",
    }
    before = len(session.box)
    accepted = True
    reason = "Surat suara diterima."
    try:
        session.box.submit(ballot)
    except ValueError as error:
        accepted = False
        reason = str(error)
    after = len(session.box)
    expected_acceptance = scenario == "valid"
    verification = "NOT_REACHED"
    if accepted or reason == expected_reasons["replay"]:
        verification = "VALID"
    elif reason == expected_reasons["signature"]:
        verification = "INVALID"
    return {
        "scenario": scenario, "expected": "DITERIMA" if expected_acceptance else "DITOLAK",
        "actual": "DITERIMA" if accepted else "DITOLAK",
        "reason": reason, "before": before, "after": after,
        "verification": verification,
        "passed": accepted == expected_acceptance
        and after == before + int(expected_acceptance)
        and reason == expected_reasons[scenario],
    }
