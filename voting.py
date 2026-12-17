import argparse
import atexit
import os
import re
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from uuid import UUID, uuid4

from Crypto.Hash import SHA256
from Crypto.Math.Numbers import Integer
from Crypto.PublicKey import ECC
from Crypto.PublicKey.ECC import EccKey, EccPoint
from Crypto.Signature import DSS


CURVE = "P-256"
GENERATOR = ECC.construct(curve=CURVE, d=1).pointQ
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
SIGNATURE_SIZE = 64
VOTER_COUNT = 5
DEMO_CHOICES = ("A", "B", "A", "A", "B")

Ciphertext = tuple[EccPoint, EccPoint]


def validate_point(point: EccPoint, label: str) -> None:
    if not isinstance(point, EccPoint) or point.curve != GENERATOR.curve:
        raise ValueError(f"{label} harus berupa titik P-256.")


def validate_ciphertext(ciphertext: Ciphertext) -> None:
    if not isinstance(ciphertext, tuple) or len(ciphertext) != 2:
        raise ValueError("Ciphertext harus berupa pasangan titik (C1, C2).")
    first, second = ciphertext
    validate_point(first, "C1")
    validate_point(second, "C2")
    if first.is_point_at_infinity():
        raise ValueError("C1 tidak boleh berupa titik identitas.")


def validate_ballot_ids(election_id: UUID, voter_id: str) -> None:
    if not isinstance(election_id, UUID):
        raise ValueError("ID pemilihan harus berupa UUID.")
    if not isinstance(voter_id, str) or re.fullmatch(r"P[0-9]{2}", voter_id) is None:
        raise ValueError("ID pemilih harus berupa P diikuti dua digit ASCII.")


def validate_key(key: EccKey, *, private: bool) -> None:
    if not isinstance(key, EccKey) or key.curve != GENERATOR.curve:
        raise ValueError("Kunci ECDSA harus menggunakan P-256.")
    if key.has_private() != private:
        kind = "privat" if private else "publik"
        raise ValueError(f"Kunci ECDSA harus berupa kunci {kind}.")
    if key.pointQ.is_point_at_infinity():
        raise ValueError("Titik publik ECDSA tidak boleh berupa titik identitas.")


def encode_point(point: EccPoint) -> bytes:
    """Encode a P-256 point for the signed payload."""
    validate_point(point, "Titik")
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

    def digest(self) -> SHA256.SHA256Hash:
        """Hash the election, voter, and ciphertext under the ballot domain."""
        validate_ballot_ids(self.election_id, self.voter_id)
        validate_ciphertext(self.ciphertext)
        first, second = self.ciphertext
        # Voter IDs have three ASCII bytes, and point prefixes determine encoded length.
        payload = b"ECC-VOTE\x01" + self.election_id.bytes + self.voter_id.encode("ascii")
        return SHA256.new(payload + encode_point(first) + encode_point(second))


def sign_ballot(ballot: SignedBallot, key: EccKey) -> SignedBallot:
    """Return a ballot signed with the voter's P-256 private key."""
    if not isinstance(ballot, SignedBallot):
        raise ValueError("Surat suara harus berupa SignedBallot.")
    validate_key(key, private=True)
    signer = DSS.new(key, "deterministic-rfc6979")
    return replace(ballot, signature=signer.sign(ballot.digest()))


class BallotBox:
    def __init__(self, election_id: UUID, public_keys: Mapping[str, EccKey]):
        if not isinstance(election_id, UUID):
            raise ValueError("ID pemilihan harus berupa UUID.")
        if not isinstance(public_keys, Mapping):
            raise ValueError("Registrasi harus berupa mapping ID pemilih ke kunci publik.")
        self._election_id = election_id
        self._public_keys: dict[str, EccKey] = {}
        for voter_id, key in public_keys.items():
            validate_ballot_ids(election_id, voter_id)
            validate_key(key, private=False)
            x, y = key.pointQ.xy
            self._public_keys[voter_id] = ECC.construct(curve=CURVE, point_x=x, point_y=y)
        self._accepted: dict[str, Ciphertext] = {}

    @property
    def election_id(self) -> UUID:
        return self._election_id

    def __len__(self) -> int:
        return len(self._accepted)

    @property
    def accepted(self) -> dict[str, Ciphertext]:
        """Return a detached snapshot indexed by voter ID."""
        return {
            voter_id: (first.copy(), second.copy())
            for voter_id, (first, second) in self._accepted.items()
        }

    def ciphertexts(self) -> tuple[Ciphertext, ...]:
        """Return a detached snapshot for tallying."""
        return tuple(self.accepted.values())

    def submit(self, ballot: SignedBallot) -> None:
        """Verify and store a defensive copy of an eligible ballot."""
        if not isinstance(ballot, SignedBallot):
            raise ValueError("Surat suara harus berupa SignedBallot.")
        validate_ballot_ids(ballot.election_id, ballot.voter_id)
        if ballot.election_id != self.election_id:
            raise ValueError("Surat suara berasal dari pemilihan lain.")
        key = self._public_keys.get(ballot.voter_id)
        if key is None:
            raise ValueError("Pemilih tidak terdaftar.")
        validate_ciphertext(ballot.ciphertext)
        if not isinstance(ballot.signature, bytes) or len(ballot.signature) != SIGNATURE_SIZE:
            raise ValueError("Tanda tangan ECDSA harus berupa 64 byte.")
        first, second = ballot.ciphertext
        verified_ballot = replace(ballot, ciphertext=(first.copy(), second.copy()))
        digest = verified_ballot.digest()
        try:
            DSS.new(key, "deterministic-rfc6979").verify(digest, verified_ballot.signature)
        except ValueError:
            raise ValueError("Tanda tangan ECDSA tidak valid.") from None
        if ballot.voter_id in self._accepted:
            raise ValueError("Pemilih sudah mengirim suara.")

        self._accepted[ballot.voter_id] = verified_ballot.ciphertext


def encrypt_vote(choice: str, public_point: EccPoint) -> Ciphertext:
    """Encrypt A as G and B as the identity using fresh EC ElGamal randomness."""
    if not isinstance(choice, str) or choice not in ("A", "B"):
        raise ValueError("Pilihan harus A atau B.")
    validate_point(public_point, "Kunci publik panitia")
    if public_point.is_point_at_infinity():
        raise ValueError("Kunci publik panitia tidak boleh berupa titik identitas.")

    # A generated P-256 key supplies a fresh random scalar r and its point rG.
    ephemeral_key = ECC.generate(curve=CURVE)
    message_point = GENERATOR * int(choice == "A")
    return ephemeral_key.pointQ, message_point + public_point * ephemeral_key.d


def tally_votes(ballots: list[Ciphertext] | tuple[Ciphertext, ...], private_scalar: int | Integer) -> tuple[int, int]:
    """Decrypt the aggregate and recover the bounded counts for A and B."""
    count_a, count_b, _, _ = tally_details(ballots, private_scalar)
    return count_a, count_b


def tally_details(
    ballots: list[Ciphertext] | tuple[Ciphertext, ...], private_scalar: int | Integer
) -> tuple[int, int, EccPoint, EccPoint]:
    """Return the final counts and the two encrypted aggregate points."""
    if not isinstance(ballots, (list, tuple)):
        raise ValueError("Daftar ciphertext harus berupa list atau tuple.")
    if isinstance(private_scalar, bool) or not isinstance(private_scalar, (int, Integer)):
        raise ValueError("Skalar privat harus berupa bilangan bulat.")
    private_scalar = int(private_scalar)
    if not 1 <= private_scalar < P256_ORDER:
        raise ValueError("Skalar privat berada di luar rentang P-256.")
    aggregate_first = GENERATOR.point_at_infinity()
    aggregate_second = GENERATOR.point_at_infinity()

    for ciphertext in ballots:
        validate_ciphertext(ciphertext)
        first, second = ciphertext
        aggregate_first = aggregate_first + first
        aggregate_second = aggregate_second + second

    total_point = aggregate_second + -(aggregate_first * private_scalar)
    candidate_point = GENERATOR.point_at_infinity()
    for count_a in range(len(ballots) + 1):
        if candidate_point == total_point:
            return count_a, len(ballots) - count_a, aggregate_first, aggregate_second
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
    if args.detail:
        print(f"\n{style('Parameter sesi', '1;36')}")
        print(f"  ID pemilihan = {election_id}")
        print_point("Q", election_key.pointQ)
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
            count = len(ballot_box)
            progress = "#" * count + " " * (VOTER_COUNT - count)
            print(f"  {style('DITERIMA', '32')} {voter_id} | [{progress}] {count}/{VOTER_COUNT} suara sah")
            if args.detail:
                print("  ECDSA valid untuk ID pemilihan, ID pemilih, C1, dan C2.")
                print(f"  Signature ECDSA (32 hex) = {ballot.signature.hex()[:32]}...")
                print_point("C1", first)
                print_point("C2", second)
            if args.demo and number == 1:
                show_rejection(ballot, "P01 dikirim ulang")
    except (EOFError, KeyboardInterrupt):
        print("\nPemilihan dihentikan sebelum semua suara masuk.")
        return 1

    ballots = ballot_box.ciphertexts()
    print(f"\n{style('Penghitungan terenkripsi', '1;36')}")
    print(f"Menjumlahkan {len(ballots)} pasangan titik dan mendekripsi hasil agregat.")
    try:
        count_a, count_b, aggregate_r, aggregate_s = tally_details(ballots, election_key.d)
    except ValueError as error:
        print(f"Penghitungan gagal: {error}", file=sys.stderr)
        return 1
    if args.detail:
        print("  R = jumlah C1")
        print_point("R", aggregate_r)
        print("  S = jumlah C2")
        print_point("S", aggregate_s)
        print_point("T = S - dR", aggregate_s + -(aggregate_r * election_key.d))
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
