"""Benchmark performa operasi ECC P-256 pada voting.py."""

import time
from dataclasses import dataclass
from uuid import uuid4

from Crypto.PublicKey import ECC
from Crypto.Signature import DSS

from voting import (
    CURVE,
    BallotBox,
    SignedBallot,
    encrypt_vote,
    sign_ballot,
    tally_details,
)

SAMPLE_SIZES = (5, 25, 50, 100, 500)


@dataclass(frozen=True)
class BenchmarkResult:
    vote_count: int
    keygen_ms: float
    enc_sign_total_ms: float
    enc_sign_per_vote_ms: float
    verify_total_ms: float
    verify_per_vote_ms: float
    tally_ms: float
    total_cycle_ms: float


def run_benchmark(vote_count: int) -> BenchmarkResult:
    election_id = uuid4()
    choices = ["A" if idx % 2 == 0 else "B" for idx in range(vote_count)]
    voter_ids = [f"P{idx % 100:02d}" for idx in range(vote_count)]

    # 1. Key Generation: 1 kunci panitia + N kunci pemilih
    t0 = time.perf_counter()
    election_key = ECC.generate(curve=CURVE)
    voter_keys = [ECC.generate(curve=CURVE) for _ in range(vote_count)]
    keygen_ms = (time.perf_counter() - t0) * 1000.0

    # 2. Encrypt + Sign: EC ElGamal + ECDSA RFC 6979
    ballots: list[SignedBallot] = []
    t0 = time.perf_counter()
    for voter_id, choice, voter_key in zip(voter_ids, choices, voter_keys, strict=True):
        ciphertext = encrypt_vote(choice, election_key.pointQ)
        ballot = sign_ballot(SignedBallot(election_id, voter_id, ciphertext), voter_key)
        ballots.append(ballot)
    enc_sign_total_ms = (time.perf_counter() - t0) * 1000.0
    enc_sign_per_vote_ms = enc_sign_total_ms / vote_count

    # 3. Verify: BallotBox.submit (N <= 100) atau DSS.verify langsung (N > 100)
    if vote_count <= 100:
        public_keys = {
            voter_id: key.public_key()
            for voter_id, key in zip(voter_ids, voter_keys, strict=True)
        }
        box = BallotBox(election_id, public_keys)
        t0 = time.perf_counter()
        for ballot in ballots:
            box.submit(ballot)
        verify_total_ms = (time.perf_counter() - t0) * 1000.0
        ciphertexts = box.ciphertexts()
    else:
        public_key_list = [key.public_key() for key in voter_keys]
        t0 = time.perf_counter()
        for ballot, pub_key in zip(ballots, public_key_list, strict=True):
            DSS.new(pub_key, "deterministic-rfc6979").verify(ballot.digest(), ballot.signature)
        verify_total_ms = (time.perf_counter() - t0) * 1000.0
        ciphertexts = tuple(ballot.ciphertext for ballot in ballots)
    verify_per_vote_ms = verify_total_ms / vote_count

    # 4. Homomorphic Tally: agregasi titik + pencarian linear logaritma diskrit
    t0 = time.perf_counter()
    count_a, count_b, _, _ = tally_details(ciphertexts, election_key.d)
    tally_ms = (time.perf_counter() - t0) * 1000.0

    expected_a = choices.count("A")
    expected_b = choices.count("B")
    if (count_a, count_b) != (expected_a, expected_b):
        raise RuntimeError(
            f"Hasil tally tidak cocok untuk N={vote_count}: "
            f"dapat ({count_a}, {count_b}), seharusnya ({expected_a}, {expected_b})."
        )

    total_cycle_ms = keygen_ms + enc_sign_total_ms + verify_total_ms + tally_ms
    return BenchmarkResult(
        vote_count=vote_count,
        keygen_ms=keygen_ms,
        enc_sign_total_ms=enc_sign_total_ms,
        enc_sign_per_vote_ms=enc_sign_per_vote_ms,
        verify_total_ms=verify_total_ms,
        verify_per_vote_ms=verify_per_vote_ms,
        tally_ms=tally_ms,
        total_cycle_ms=total_cycle_ms,
    )


def print_table(results: list[BenchmarkResult]) -> None:
    headers = (
        "Jumlah Suara",
        "KeyGen (ms)",
        "Enc+Sign/suara (ms)",
        "Verify/suara (ms)",
        "Tally Total (ms)",
        "Total Siklus (ms)",
    )
    rows = [
        (
            str(r.vote_count),
            f"{r.keygen_ms:.2f}",
            f"{r.enc_sign_per_vote_ms:.3f}",
            f"{r.verify_per_vote_ms:.3f}",
            f"{r.tally_ms:.2f}",
            f"{r.total_cycle_ms:.2f}",
        )
        for r in results
    ]
    widths = [
        max(len(header), *(len(row[col]) for row in rows))
        for col, header in enumerate(headers)
    ]
    separator = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def format_row(cells: tuple[str, ...], *, right_align: bool) -> str:
        formatted = []
        for cell, width in zip(cells, widths, strict=True):
            aligned = cell.rjust(width) if right_align else cell.center(width)
            formatted.append(f" {aligned} ")
        return "|" + "|".join(formatted) + "|"

    print("Benchmark Performa ECC P-256 (EC ElGamal + ECDSA RFC 6979)")
    print(separator)
    print(format_row(headers, right_align=False))
    print(separator)
    for row in rows:
        print(format_row(row, right_align=True))
    print(separator)

    total_keys = sum(r.vote_count + 1 for r in results)
    total_votes = sum(r.vote_count for r in results)
    avg_keygen_per_key = sum(r.keygen_ms for r in results) / total_keys
    avg_enc_sign = sum(r.enc_sign_total_ms for r in results) / total_votes
    avg_verify = sum(r.verify_total_ms for r in results) / total_votes
    avg_tally_per_vote = sum(r.tally_ms for r in results) / total_votes

    print("\nRingkasan Rata-Rata Waktu per Operasi (tertimbang di seluruh pengujian):")
    print(f"  - KeyGen per kunci (P-256)          : {avg_keygen_per_key:.3f} ms")
    print(f"  - Encrypt + Sign per suara          : {avg_enc_sign:.3f} ms")
    print(f"  - Verify ECDSA per suara            : {avg_verify:.3f} ms")
    print(f"  - Homomorphic Tally per suara       : {avg_tally_per_vote:.3f} ms")
    print("  Catatan: N <= 100 memakai BallotBox.submit(); N > 100 memakai DSS.verify() langsung.")


def main() -> int:
    results = [run_benchmark(n) for n in SAMPLE_SIZES]
    print_table(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
