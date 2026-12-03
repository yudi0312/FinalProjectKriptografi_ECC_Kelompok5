import argparse
import atexit
import os
import sys
from collections.abc import Iterable
from dataclasses import dataclass, replace
from uuid import UUID, uuid4

from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.PublicKey.ECC import EccKey, EccPoint
from Crypto.Signature import DSS


CURVE = "P-256"
GENERATOR = ECC.construct(curve=CURVE, d=1).pointQ
VOTER_COUNT = 5
DEMO_CHOICES = ("A", "B", "A", "A", "B")

Ciphertext = tuple[EccPoint, EccPoint]


def encode_point(point: EccPoint) -> bytes:
    if point.is_point_at_infinity():
        return b"\x00"
    x, y = point.xy
    return b"\x04" + int(x).to_bytes(32, "big") + int(y).to_bytes(32, "big")


@dataclass(frozen=True)
class SignedBallot:
    election_id: UUID
    voter_id: str
    ciphertext: Ciphertext
    signature: bytes = b""

    def digest(self):
        first, second = self.ciphertext
        # Voter IDs have three ASCII bytes, and point prefixes determine encoded length.
        payload = b"ECC-VOTE\x01" + self.election_id.bytes + self.voter_id.encode("ascii")
        return SHA256.new(payload + encode_point(first) + encode_point(second))


def sign_ballot(ballot: SignedBallot, key: EccKey) -> SignedBallot:
    signer = DSS.new(key, "deterministic-rfc6979")
    return replace(ballot, signature=signer.sign(ballot.digest()))


class BallotBox:
    def __init__(self, election_id: UUID, public_keys: dict[str, EccKey]):
        self.election_id = election_id
        self.public_keys = public_keys
        self.accepted: dict[str, Ciphertext] = {}

    def submit(self, ballot: SignedBallot) -> None:
        if ballot.election_id != self.election_id:
            raise ValueError("Surat suara berasal dari pemilihan lain.")
        key = self.public_keys.get(ballot.voter_id)
        if key is None:
            raise ValueError("Pemilih tidak terdaftar.")
        try:
            DSS.new(key, "deterministic-rfc6979").verify(ballot.digest(), ballot.signature)
        except ValueError:
            raise ValueError("Tanda tangan ECDSA tidak valid.") from None
        if ballot.voter_id in self.accepted:
            raise ValueError("Pemilih sudah mengirim suara.")

        first, second = ballot.ciphertext
        self.accepted[ballot.voter_id] = first.copy(), second.copy()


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
            choice = input(f"Pemilih {voter}/{VOTER_COUNT} [A/B]: ").strip().upper()
            if choice in ("A", "B"):
                yield choice
                break
            print("Pilihan tidak valid. Masukkan A atau B.")


def print_point(label: str, point: EccPoint) -> None:
    if point.is_point_at_infinity():
        print(f"  {label} = O")
        return
    x, y = point.xy
    print(f"  {label}:")
    print(f"    x = {int(x):064x}")
    print(f"    y = {int(y):064x}")


def enable_terminal_color() -> bool:
    if "NO_COLOR" in os.environ or not sys.stdout.isatty() or os.environ.get("TERM") == "dumb":
        return False
    if os.name != "nt":
        return True

    import ctypes
    import msvcrt
    from ctypes import wintypes

    console = ctypes.windll.kernel32
    handle = wintypes.HANDLE(msvcrt.get_osfhandle(sys.stdout.fileno()))
    mode = wintypes.DWORD()
    if not console.GetConsoleMode(handle, ctypes.byref(mode)):
        return False
    enable_virtual_terminal_processing = 0x0004
    if not console.SetConsoleMode(handle, mode.value | enable_virtual_terminal_processing):
        return False
    atexit.register(console.SetConsoleMode, handle, mode.value)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Simulasi pemilihan dengan EC ElGamal dan ECDSA.")
    parser.add_argument("--demo", action="store_true", help="Gunakan lima suara contoh.")
    parser.add_argument("--detail", action="store_true", help="Tampilkan koordinat, verifikasi, dan langkah penghitungan.")
    args = parser.parse_args()

    election_key = ECC.generate(curve=CURVE)
    election_id = uuid4()
    voter_keys = {f"P{number:02}": ECC.generate(curve=CURVE) for number in range(1, VOTER_COUNT + 1)}
    ballot_box = BallotBox(election_id, {voter: key.public_key() for voter, key in voter_keys.items()})
    choices = DEMO_CHOICES if args.demo else interactive_choices()
    use_color = enable_terminal_color()

    def style(message: str, code: str) -> str:
        return f"\x1b[{code}m{message}\x1b[0m" if use_color else message

    def show_rejection(ballot: SignedBallot, scenario: str) -> None:
        try:
            ballot_box.submit(ballot)
        except ValueError as error:
            print(f"  {style('DITOLAK', '31')}  {scenario} | {error}")
            return
        raise RuntimeError(f"Paket demo semestinya ditolak: {scenario}.")

    border = "+" + "-" * 46 + "+"
    print(style(border, "36"))
    print(style(f"| {'Pemilihan Ketua Kelas':44} |", "1;36"))
    print(f"| {'EC ElGamal + ECDSA | P-256':44} |")
    print(style(border, "36"))
    print(f"\n{style('Verifikasi surat suara', '1;36')}")
    print(f"  [{' ' * VOTER_COUNT}] 0/{VOTER_COUNT} suara sah")
    if args.demo:
        print(f"Pilihan demo: {', '.join(DEMO_CHOICES)}")
    else:
        print("Ketik A untuk Kandidat A atau B untuk Kandidat B.")

    try:
        for number, choice in enumerate(choices, start=1):
            voter_id = f"P{number:02}"
            ciphertext = encrypt_vote(choice, election_key.pointQ)
            ballot = sign_ballot(SignedBallot(election_id, voter_id, ciphertext), voter_keys[voter_id])
            first, second = ciphertext
            if args.demo and number == 1:
                show_rejection(replace(ballot, ciphertext=(first, second + GENERATOR)), "C2 diubah")

            ballot_box.submit(ballot)
            count = len(ballot_box.accepted)
            progress = "#" * count + " " * (VOTER_COUNT - count)
            print(f"  {style('DITERIMA', '32')} {voter_id} | [{progress}] {count}/{VOTER_COUNT} suara sah")
            if args.detail:
                print("  ECDSA valid untuk ID pemilihan, ID pemilih, C1, dan C2.")
                print_point("C1", first)
                print_point("C2", second)
            if args.demo and number == 1:
                show_rejection(ballot, "P01 dikirim ulang")
    except (EOFError, KeyboardInterrupt):
        print("\nPemilihan dihentikan sebelum semua suara masuk.")
        return 1

    ballots = list(ballot_box.accepted.values())
    print(f"\n{style('Penghitungan terenkripsi', '1;36')}")
    print(f"Menjumlahkan {len(ballots)} pasangan titik dan mendekripsi hasil agregat.")
    count_a, count_b = tally_votes(ballots, election_key.d)
    if args.detail:
        print("  R = jumlah C1")
        print("  S = jumlah C2")
        total_point = f"{count_a}G" if count_a else "0G (O)"
        print(f"  S - dR = {total_point}")

    print()
    print(style(border, "36"))
    print(style(f"| {'Hasil pemilihan':44} |", "1;36"))
    score = f"Kandidat A: {count_a} suara   Kandidat B: {count_b} suara"
    print(f"| {style(f'{score:44}', '1')} |")
    print(f"| {f'Total suara sah: {len(ballots)}':44} |")
    print(style(border, "36"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
