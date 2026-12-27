#!/usr/bin/env python3
"""
Simulateur autonome (donnees 100% synthetiques) illustrant la classe de bug
"Root-of-Trust Propagation Desynchronization" a la frontiere Bootloader -> EL3 -> TEE,
ainsi que le test differentiel CI/KAT permettant de la detecter automatiquement.

Aucune donnee reelle, aucun offset materiel, aucune constante constructeur.
Usage : python3 lab/test_rot_boundary.py
"""

from dataclasses import dataclass
import hashlib
import hmac
import struct
import unittest


def ctr_xor_block(key: bytes, block_index: int, data: bytes) -> bytes:
    """Chiffrement/dechiffrement symetrique par bloc de 256 octets (mode compteur CTR)."""
    out = bytearray(len(data))
    iv_prefix = b"\x00" * 12 + struct.pack(">I", block_index)
    for offset in range(0, len(data), 32):
        ks = hashlib.sha256(key + iv_prefix + struct.pack(">I", offset // 32)).digest()
        chunk = data[offset : offset + 32]
        for i, b in enumerate(chunk):
            out[offset + i] = b ^ ks[i]
    return bytes(out)


class HardwareCryptoEngine:
    """Modele synthetique d'un moteur crypto materiel lie aux eFuses."""

    def __init__(self, efuse_secret: bytes) -> None:
        self._efuse_secret = efuse_secret

    def derive(self, profile_id: int, out_len: int) -> bytes:
        label = b"PROFILE_RPMB" if profile_id == 0 else b"PROFILE_HUK"
        out = bytearray()
        counter = 1
        while len(out) < out_len:
            msg = bytes([counter]) + label + b"\x00CTX" + bytes([(out_len * 8) & 0xFF])
            out.extend(hmac.new(self._efuse_secret, msg, hashlib.sha256).digest()[:16])
            counter += 1
        return bytes(out[:out_len])


@dataclass
class BootParamPage:
    rpmb_key: bytes
    key_param_seed: bytes
    public_hw_id: bytes


class Stage2Bootloader:
    """Simule l'assemblage de la page de parametres passee a EL3 puis au TEE."""

    def __init__(self, crypto: HardwareCryptoEngine, public_hw_id: bytes, buggy_pointer: bool) -> None:
        self.crypto = crypto
        self.public_hw_id = public_hw_id
        self.buggy_pointer = buggy_pointer

    def build_boot_param_page(self) -> BootParamPage:
        rpmb_key = self.crypto.derive(profile_id=0, out_len=32)
        hw_raw_huk = self.crypto.derive(profile_id=1, out_len=16)

        # Classe de bug : copie d'un champ BOOT_ARG public au lieu du tampon hw_raw_huk
        seed = self.public_hw_id if self.buggy_pointer else hw_raw_huk
        return BootParamPage(
            rpmb_key=rpmb_key,
            key_param_seed=seed,
            public_hw_id=self.public_hw_id,
        )


class TeeKeyDaemon:
    """Modele synthetique de derivation logicielle dans le TEE."""

    VENDOR_TAG = b"SYNTH_VENDOR"
    PLATFORM_TAG = b"SYNTH_PLAT"

    def __init__(self, page: BootParamPage) -> None:
        self.rpmb_key = page.rpmb_key
        self.master_huk = self._kdf(page.key_param_seed, self.PLATFORM_TAG)

    @classmethod
    def _kdf(cls, key: bytes, label: bytes) -> bytes:
        return hashlib.sha256(key + b"\x00\x00\x00\x00" + cls.VENDOR_TAG + label).digest()

    def derive_ta_key(self, ta_uuid_hex: str) -> bytes:
        return self._kdf(self.master_huk, (ta_uuid_hex + ".").encode("ascii"))


class SimulatedRpmbStorage:
    """Stockage RPMB : ecriture authentifiee HMAC-SHA256, lecture brute ouverte."""

    def __init__(self, rpmb_key: bytes) -> None:
        self._rpmb_key = rpmb_key
        self._blocks: dict[int, bytes] = {}

    def write_block(self, block_index: int, ciphertext: bytes, mac: bytes) -> bool:
        expected = hmac.new(
            self._rpmb_key, struct.pack(">I", block_index) + ciphertext, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected, mac):
            return False
        self._blocks[block_index] = ciphertext
        return True

    def read_raw_block(self, block_index: int) -> bytes:
        # Selon JEDEC RPMB, la lecture brute ne requiert pas la cle HMAC
        return self._blocks[block_index]


def ci_differential_kat(efuse_secret: bytes, buggy_pointer: bool) -> bool:
    """
    Test differentiel CI/CD recommande (docs/04) :
    Si seul l'identifiant public varie (efuse_secret constant), MasterHUK DOIT rester invariant.
    Si seul efuse_secret varie (public_hw_id constant), MasterHUK DOIT changer.
    """
    id_a = bytes.fromhex("11" * 16)
    id_b = bytes.fromhex("22" * 16)
    efuse_alt = bytes.fromhex("ff" * 32)

    huk_a = TeeKeyDaemon(
        Stage2Bootloader(HardwareCryptoEngine(efuse_secret), id_a, buggy_pointer).build_boot_param_page()
    ).master_huk
    huk_b = TeeKeyDaemon(
        Stage2Bootloader(HardwareCryptoEngine(efuse_secret), id_b, buggy_pointer).build_boot_param_page()
    ).master_huk
    huk_efuse_alt = TeeKeyDaemon(
        Stage2Bootloader(HardwareCryptoEngine(efuse_alt), id_a, buggy_pointer).build_boot_param_page()
    ).master_huk

    return (huk_a == huk_b) and (huk_a != huk_efuse_alt)


class TestRootOfTrustBoundary(unittest.TestCase):
    EFUSE_SECRET = bytes.fromhex("0123456789abcdef" * 4)
    PUBLIC_HW_ID = bytes.fromhex("aabbccddeeff00112233445566778899")
    TA_UUID = "00112233445566778899aabbccddeeff"
    PLAINTEXT_BLOCK = b"SYNTH_HDR" + (b"\x00" * (256 - 9))

    def _provision_and_dump(self, buggy_pointer: bool) -> tuple[SimulatedRpmbStorage, bytes]:
        crypto = HardwareCryptoEngine(self.EFUSE_SECRET)
        page = Stage2Bootloader(crypto, self.PUBLIC_HW_ID, buggy_pointer).build_boot_param_page()
        key_daemon = TeeKeyDaemon(page)
        rpmb = SimulatedRpmbStorage(page.rpmb_key)

        ta_key = key_daemon.derive_ta_key(self.TA_UUID)
        ct = ctr_xor_block(ta_key, block_index=42, data=self.PLAINTEXT_BLOCK)
        mac = hmac.new(page.rpmb_key, struct.pack(">I", 42) + ct, hashlib.sha256).digest()
        self.assertTrue(rpmb.write_block(42, ct, mac))
        return rpmb, rpmb.read_raw_block(42)

    def test_1_crypto_engine_unit_test_passes_independently(self) -> None:
        """Un test unitaire isole du moteur crypto ne detecte pas un bug de propagation."""
        crypto = HardwareCryptoEngine(self.EFUSE_SECRET)
        self.assertEqual(len(crypto.derive(0, 32)), 32)
        self.assertEqual(len(crypto.derive(1, 16)), 16)
        self.assertNotEqual(crypto.derive(1, 16), self.PUBLIC_HW_ID)

    def test_2_rpmb_write_integrity_still_holds_when_huk_is_buggy(self) -> None:
        """Asymetrie : l'ecriture RPMB reste protegee par l'eFuse meme si le HUK est bugue."""
        rpmb, ct = self._provision_and_dump(buggy_pointer=True)
        forged_mac = hmac.new(self.PUBLIC_HW_ID, struct.pack(">I", 42) + ct, hashlib.sha256).digest()
        self.assertFalse(rpmb.write_block(42, ct, forged_mac))

    def test_3_buggy_bootloader_allows_offline_decryption_from_public_id(self) -> None:
        """Avec le bug de pointeur, PUBLIC_HW_ID + dump RPMB suffisent a dechiffrer hors ligne."""
        _, ct = self._provision_and_dump(buggy_pointer=True)
        offline_master = TeeKeyDaemon._kdf(self.PUBLIC_HW_ID, TeeKeyDaemon.PLATFORM_TAG)
        offline_ta_key = TeeKeyDaemon._kdf(offline_master, (self.TA_UUID + ".").encode("ascii"))
        recovered = ctr_xor_block(offline_ta_key, block_index=42, data=ct)
        self.assertEqual(recovered, self.PLAINTEXT_BLOCK)

    def test_4_ci_differential_kat_catches_buggy_bootloader(self) -> None:
        """Le test differentiel CI/KAT echoue immediatement sur l'implementation buguee."""
        self.assertFalse(ci_differential_kat(self.EFUSE_SECRET, buggy_pointer=True))

    def test_5_fixed_bootloader_passes_ci_kat_and_blocks_offline_recovery(self) -> None:
        """Une fois le pointeur corrige, le KAT CI passe et l'attaque hors ligne echoue."""
        self.assertTrue(ci_differential_kat(self.EFUSE_SECRET, buggy_pointer=False))
        _, ct = self._provision_and_dump(buggy_pointer=False)
        offline_master = TeeKeyDaemon._kdf(self.PUBLIC_HW_ID, TeeKeyDaemon.PLATFORM_TAG)
        offline_ta_key = TeeKeyDaemon._kdf(offline_master, (self.TA_UUID + ".").encode("ascii"))
        recovered = ctr_xor_block(offline_ta_key, block_index=42, data=ct)
        self.assertNotEqual(recovered, self.PLAINTEXT_BLOCK)


if __name__ == "__main__":
    unittest.main(verbosity=2)
