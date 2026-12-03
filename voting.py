import argparse
from collections.abc import Iterable

from Crypto.PublicKey import ECC
from Crypto.PublicKey.ECC import EccPoint


CURVE = "P-256"
GENERATOR = ECC.construct(curve=CURVE, d=1).pointQ
VOTER_COUNT = 5
DEMO_CHOICES = ("A", "B", "A", "A", "B")

Ciphertext = tuple[EccPoint, EccPoint]


def encrypt_vote(choice: str, public_point: EccPoint) -> Ciphertext:
    if choice not in ("A", "B"):
        raise ValueError("Pilihan harus A atau B.")

    # A generated P-256 key supplies a fresh random scalar r and its point rG.
    ephemeral_key = ECC.generate(curve=CURVE)
    message_point = GENERATOR * int(choice == "A")
    return ephemeral_key.pointQ, message_point + public_point * ephemeral_key.d


def tally_votes(ballots: list[Ciphertext], private_scalar: int) -> tuple[int, int]:
    aggregate_first = GENERATOR.point_at_infinity()
    aggregate_second = GENERATOR.point_at_infinity()

    for first, second in ballots:
        aggregate_first = aggregate_first + first
        aggregate_second = aggregate_second + second

    total_point = aggregate_second + -(aggregate_first * private_scalar)
    candidate_point = GENERATOR.point_at_infinity()
    for count_a in range(len(ballots) + 1):
        if candidate_point == total_point:
            return count_a, len(ballots) - count_a
        candidate_point = candidate_point + GENERATOR

    raise ValueError("Hasil dekripsi berada di luar rentang jumlah suara.")


def interactive_choices() -> Iterable[str]:
    for voter in range(1, VOTER_COUNT + 1):
        while True:
            choice = input(f"Pemilih {voter}, pilih kandidat A atau B: ").strip().upper()
            if choice in ("A", "B"):
                yield choice
                break
            print("Pilihan tidak valid. Masukkan A atau B.")


def format_point(point: EccPoint) -> str:
    if point.is_point_at_infinity():
        return "O"
    x, y = point.xy
    return f"({int(x):064x}, {int(y):064x})"


def main() -> int:
    parser = argparse.ArgumentParser(description="Simulasi penghitungan suara EC ElGamal.")
    parser.add_argument("--demo", action="store_true", help="Gunakan lima suara contoh.")
    args = parser.parse_args()

    election_key = ECC.generate(curve=CURVE)
    choices = DEMO_CHOICES if args.demo else interactive_choices()
    ballots: list[Ciphertext] = []

    print("Pemilihan ketua kelas | EC ElGamal P-256")
    if args.demo:
        print(f"Pilihan demo: {', '.join(DEMO_CHOICES)}")

    try:
        for choice in choices:
            first, second = encrypt_vote(choice, election_key.pointQ)
            ballots.append((first, second))
            print(f"Suara terenkripsi {len(ballots)}/{VOTER_COUNT}")
            print(f"  C1 = {format_point(first)}")
            print(f"  C2 = {format_point(second)}")
    except (EOFError, KeyboardInterrupt):
        print("\nPemilihan dihentikan sebelum semua suara masuk.")
        return 1

    count_a, count_b = tally_votes(ballots, election_key.d)
    print(f"\nHasil dekripsi agregat dari {len(ballots)} suara")
    print(f"Kandidat A: {count_a}")
    print(f"Kandidat B: {count_b}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
