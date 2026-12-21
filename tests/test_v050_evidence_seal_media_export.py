#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 Ziqi Xiao
# SPDX-License-Identifier: MIT
"""
Comprehensive Functional & Adversarial Security Suite for `starshield-forensics v0.5.0`
(`tests/test_v050_evidence_seal_media_export.py`).

Covers:
  1. Offline Tamper-Evident Evidence Chain Sealing (`seal_evidence_path`, `verify_evidence_seal`):
     dual pre/post-read SHA-256 invariance, dir_fd no-follow traversal, symlink/FIFO/surrogate
     rejection, atomic 0600 `--output` & private-key clobber guards, duplicate/`..` `rel_path`
     rejection, fail-closed `--tsa-ca-file` & metadata cross-checks, live-disk tamper detection,
     and complete masked-mode redaction airlock.
  2. Pure-Stdlib ASN.1/DER RFC 3161 Time-Stamp Protocol:
     canonical `TimeStampReq`, OID base-128 VLQ (`2.999.1`), positional `TSTInfo`, strict
     `AlgorithmIdentifier`, `PKIStatusInfo.failInfo`, leap-second `GeneralizedTime`, external TSR
     nonce enforcement, malformed/indefinite/overlong/deeply-nested DER bombs, and public-IP/NAT64
     HTTPS anti-SSRF TSA URL validation.
  3. Real Local OpenSSH `Ed25519` (`SSHSIG`) End-to-End Signing & Verification (enforcing
     `ssh-ed25519` key type and rejecting RSA keys & forged envelopes).
  4. Structural `RIFF/WebP` (RFC 9649) & `ISO BMFF MP4/MOV` (ISO/IEC 14496-12) Container Inspection:
     exact 10-byte `VP8X` + flag cross-check, zero-pad check, FullBox/QuickTime `meta`, `©too`/`©swr`
     UTF-8 `data` unwrap (ignoring binary cover art), QuickTime Pascal `hdlr`, `mvhd` v0/v1/invalid
     versions, auto-detect anti-FP, depth/size bombs, and full masked-mode airlock.
  5. Deterministic `CASE / UCO 1.3.0 JSON-LD` (`uco-vocabulary:HashNameVocab`, zero `"unknown"`
     `xsd:hexBinary`, zero fabricated `1970-01-01`) & `Google Timesketch JSONL` (epoch-ms
     `deletetime`, honest RFC 3161 trust labels, strict UTC parsing).
  6. 10-Tool Read-Only Offline MCP Airlock (`starshield_verify_seal`, `starshield_inspect_media_container`)
     and self-verifying `starshield demo` v0.5.0 engines.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import io
import ipaddress
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT_STR = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT_STR not in sys.path:
    sys.path.insert(0, _REPO_ROOT_STR)

from starshield import __version__  # noqa: E402
from starshield.cli import (  # noqa: E402
    build_acquisition_manifest,
    build_demo_report,
    build_synthetic_leveldb_wal_bytes,
    main as cli_main,
)
from starshield.evidence_seal import (  # noqa: E402
    OID_SHA256,
    SEAL_SCHEMA_VERSION,
    _der_decode_generalized_time,
    _der_decode_oid,
    _der_encode_integer,
    _der_encode_oid,
    _der_encode_sequence,
    _der_tlv,
    apply_seal_redaction,
    build_rfc3161_request,
    build_synthetic_rfc3161_response,
    canonical_envelope_core_bytes,
    parse_rfc3161_timestamp_response,
    seal_evidence_path,
    validate_public_tsa_url,
    verify_evidence_seal,
)
from starshield.exporters import (  # noqa: E402
    CASE_UCO_CONTEXT,
    build_timesketch_events,
    export_case_uco_jsonld,
    export_timesketch_jsonl,
)
from starshield.image_containers import build_valid_png_with_iccp, inspect_image_container  # noqa: E402
from starshield.leveldb_log import SafeDiagnosticError, parse_leveldb_wal  # noqa: E402
from starshield.mcp_server import MCP_TOOLS, run_mcp_stdio_server  # noqa: E402
from starshield.media_containers import (  # noqa: E402
    apply_media_redaction,
    build_valid_mp4_with_mvhd_and_xmp,
    build_valid_webp_with_xmp_and_iccp,
    inspect_media_container,
)


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = cli_main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class TestV050EvidenceSealMediaExport(unittest.TestCase):
    def test_01_evidence_seal_dual_hash_disk_tamper_fail_closed_and_guards(self) -> None:
        self.assertEqual(__version__, "0.6.0")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ev_dir = root / "CANARY_EVIDENCE_DIR"
            (ev_dir / "nested").mkdir(parents=True)
            f1 = ev_dir / "invoice_alpha.txt"
            f2 = ev_dir / "nested" / "chat_log.bin"
            f1.write_bytes(b"Meridian Logistics Ltd invoice GBP 18,400.00\n")
            f2.write_bytes(b"\x00\x01\x02synthetic-payload-vector")

            seal_out = root / "bundle_seal.json"
            # Refusal to write --output inside target evidence directory
            rc_inside, _, _ = _run_cli(["seal", str(ev_dir), "--output", str(ev_dir / "bad_inside.json")])
            self.assertEqual(rc_inside, 2)
            self.assertFalse((ev_dir / "bad_inside.json").exists())

            # Clean CLI seal with privacy-by-default stdout & canonical 0600 --output file
            rc_seal, stdout_seal, _ = _run_cli(["seal", str(ev_dir), "--output", str(seal_out)])
            self.assertEqual(rc_seal, 0)
            self.assertTrue(seal_out.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(seal_out).st_mode), 0o600)
            disp_obj = json.loads(stdout_seal)
            self.assertTrue(disp_obj["redacted_display_view"])
            self.assertEqual(disp_obj["envelope_sha256"], "[OMITTED_IN_MASKED_MODE]")
            self.assertIsNone(disp_obj["total_bytes"])
            self.assertNotIn("CANARY_EVIDENCE_DIR", stdout_seal)
            self.assertNotIn("invoice_alpha.txt", stdout_seal)
            self.assertNotIn("chat_log.bin", stdout_seal)

            # Refusal to overwrite existing --output without --allow-overwrite
            rc_no_ow, _, _ = _run_cli(["seal", str(ev_dir), "--output", str(seal_out)])
            self.assertEqual(rc_no_ow, 2)

            # Verify canonical envelope content and determinism
            env_disk = json.loads(seal_out.read_text(encoding="utf-8"))
            self.assertEqual(env_disk["schema_version"], SEAL_SCHEMA_VERSION)
            self.assertEqual(env_disk["file_count"], 2)
            self.assertTrue(env_disk["read_only_invariance_verified"])
            self.assertEqual(env_disk["rfc3161"]["mode"], "offline_tsq_only")
            env_second = seal_evidence_path(ev_dir)
            self.assertEqual(env_disk["envelope_sha256"], env_second["envelope_sha256"])

            # Verify clean live disk via CLI -> exit 0, zero path/hash leak in default stdout
            rc_ver, stdout_ver, _ = _run_cli(["verify-seal", str(seal_out), "--target", str(ev_dir)])
            self.assertEqual(rc_ver, 0)
            ver_obj = json.loads(stdout_ver)
            self.assertTrue(ver_obj["verified"])
            self.assertTrue(ver_obj["envelope_digest_verified"])
            self.assertTrue(ver_obj["disk_verified"])
            self.assertEqual(ver_obj["envelope_sha256"], "[OMITTED_IN_MASKED_MODE]")
            self.assertIsNone(ver_obj["total_bytes"])

            # Fail-closed CMS check: passing --tsa-ca-file without a TSR MUST FAIL (not silent no-op!)
            ver_cms_missing = verify_evidence_seal(env_disk, tsa_ca_file=root / "nonexistent_ca.pem")
            self.assertFalse(ver_cms_missing["verified"])
            self.assertTrue(any("no RFC 3161 timestamp token" in i for i in ver_cms_missing["issues"]))

            # Fail-closed dangling optional flags
            self.assertFalse(verify_evidence_seal(env_disk, tsa_untrusted_chain_file=seal_out)["verified"])
            self.assertFalse(verify_evidence_seal(env_disk, signer_identity="analyst@example.test")["verified"])

            # Metadata tampering cross-checks & safe malformed total_bytes & MAX_SEAL_FILES cap
            bad_tb = copy.deepcopy(env_disk)
            bad_tb["total_bytes"] = 999999
            self.assertFalse(verify_evidence_seal(bad_tb)["verified"])

            bad_tb_type = copy.deepcopy(env_disk)
            bad_tb_type["total_bytes"] = {}
            self.assertFalse(verify_evidence_seal(bad_tb_type)["verified"])

            bad_inv = copy.deepcopy(env_disk)
            bad_inv["read_only_invariance_verified"] = False
            self.assertFalse(verify_evidence_seal(bad_inv)["verified"])

            bad_post = copy.deepcopy(env_disk)
            bad_post["items"][0]["post_read_sha256"] = "00" * 32
            self.assertFalse(verify_evidence_seal(bad_post)["verified"])

            too_many_items = [
                {"rel_path": f"f_{i:04d}.bin", "sha256": "11" * 32, "size_bytes": 1} for i in range(2001)
            ]
            too_many_env = {
                "schema_version": SEAL_SCHEMA_VERSION,
                "items": too_many_items,
                "envelope_sha256": hashlib.sha256(canonical_envelope_core_bytes(too_many_items)).hexdigest(),
                "total_bytes": 2001,
            }
            self.assertFalse(verify_evidence_seal(too_many_env)["verified"])

            # 1-byte modification detection -> CLI exit 1 & masked hashes
            f1.write_bytes(b"Meridian Logistics Ltd invoice GBP 18,400.01\n")
            rc_mod, stdout_mod, _ = _run_cli(["verify-seal", str(seal_out), "--target", str(ev_dir)])
            self.assertEqual(rc_mod, 1)
            mod_obj = json.loads(stdout_mod)
            self.assertFalse(mod_obj["verified"])
            self.assertFalse(mod_obj["disk_verified"])
            self.assertEqual(mod_obj["disk_mismatches"][0]["reason"], "digest_or_size_mismatch")
            self.assertTrue(mod_obj["disk_mismatches"][0]["rel_path"].startswith("[REDACTED_PATH_HMAC:"))
            self.assertEqual(mod_obj["disk_mismatches"][0]["expected_sha256"], "[OMITTED_IN_MASKED_MODE]")
            self.assertNotIn("invoice_alpha.txt", stdout_mod)

            # Restore f1, test extra file & deleted file detection
            f1.write_bytes(b"Meridian Logistics Ltd invoice GBP 18,400.00\n")
            extra_f = ev_dir / "rogue_injected.txt"
            extra_f.write_bytes(b"unexpected")
            rc_extra, stdout_extra, _ = _run_cli(["verify-seal", str(seal_out), "--target", str(ev_dir)])
            self.assertEqual(rc_extra, 1)
            self.assertEqual(json.loads(stdout_extra)["disk_mismatches"][0]["reason"], "unexpected_extra_file")
            extra_f.unlink()

            f2.unlink()
            rc_del, stdout_del, _ = _run_cli(["verify-seal", str(seal_out), "--target", str(ev_dir)])
            self.assertEqual(rc_del, 1)
            self.assertEqual(json.loads(stdout_del)["disk_mismatches"][0]["reason"], "missing_on_disk")

            # Missing target path must NOT leak raw path canary in `issues`
            missing_target = root / "CANARY_SECRET_MISSING_TARGET_9981"
            ver_miss = verify_evidence_seal(env_disk, target_path=missing_target)
            self.assertFalse(ver_miss["verified"])
            self.assertNotIn("CANARY_SECRET_MISSING_TARGET_9981", json.dumps(ver_miss))

            # Symlink target & symlink inside tree strictly rejected
            sym_target = root / "sym_ev"
            sym_target.symlink_to(ev_dir)
            with self.assertRaises(SafeDiagnosticError):
                seal_evidence_path(sym_target)

            sym_inner = ev_dir / "link_in.txt"
            sym_inner.symlink_to(f1)
            with self.assertRaises(SafeDiagnosticError):
                seal_evidence_path(ev_dir)
            sym_inner.unlink()

            # Duplicate & traversal rel_path rejected
            for bad_items in (
                [
                    {"rel_path": "a.txt", "sha256": "a" * 64, "size_bytes": 1, "read_only_invariant": True},
                    {"rel_path": "a.txt", "sha256": "b" * 64, "size_bytes": 1, "read_only_invariant": True},
                ],
                [{"rel_path": "../escape.txt", "sha256": "a" * 64, "size_bytes": 1, "read_only_invariant": True}],
                [{"rel_path": "a//b.txt", "sha256": "a" * 64, "size_bytes": 1, "read_only_invariant": True}],
            ):
                bad_env = {
                    "schema_version": SEAL_SCHEMA_VERSION,
                    "items": bad_items,
                    "envelope_sha256": hashlib.sha256(canonical_envelope_core_bytes(bad_items)).hexdigest(),
                }
                self.assertFalse(verify_evidence_seal(bad_env)["verified"])

            # Non-mutating redaction invariant
            snap = copy.deepcopy(env_disk)
            _ = apply_seal_redaction(env_disk, redact=True)
            self.assertEqual(env_disk, snap)

    def test_02_rfc3161_der_oid_vlq_strict_tstinfo_redaction_and_ssrf_guards(self) -> None:
        # Base-128 VLQ OID roundtrip for 2.Y with Y >= 48 (X.690 §8.19.4)
        for oid_s in ("2.999.1", "2.48.0.1", OID_SHA256, "1.3.6.1.4.1.55555.1.1"):
            enc = _der_encode_oid(oid_s)
            self.assertEqual(_der_decode_oid(enc[2:]), oid_s)

        # GeneralizedTime leap second & trailing zeros normalization + zero reflection on malformed text
        self.assertEqual(_der_decode_generalized_time(b"20261231235960Z"), "2027-01-01T00:00:00Z")
        self.assertEqual(_der_decode_generalized_time(b"20260115120000.000Z"), "2026-01-15T12:00:00Z")
        self.assertEqual(_der_decode_generalized_time(b"20260115120000.125000Z"), "2026-01-15T12:00:00.125Z")

        digest = hashlib.sha256(b"starshield-rfc3161-vector").hexdigest()
        tsq, nonce = build_rfc3161_request(digest, nonce=0x1122334455667788, cert_req=True)
        self.assertGreater(len(tsq), 40)
        self.assertEqual(tsq[0], 0x30)

        # Valid synthetic TimeStampResp roundtrip
        tsr = build_synthetic_rfc3161_response(
            digest,
            nonce=nonce,
            gen_time_utc="2026-12-14T08:30:00Z",
            serial_number=0xABCDEF0123,
        )
        ver = parse_rfc3161_timestamp_response(tsr, expected_sha256=digest, expected_nonce=nonce)
        self.assertTrue(ver["valid_der"])
        self.assertEqual(ver["pki_status"], 0)
        self.assertEqual(ver["signed_data_version"], 3)
        self.assertEqual(ver["signer_count"], 0)
        self.assertEqual(ver["hash_algorithm_oid"], OID_SHA256)
        self.assertEqual(ver["message_imprint_sha256"], digest)
        self.assertEqual(ver["gen_time_utc"], "2026-12-14T08:30:00Z")
        self.assertEqual(ver["serial_number_hex"], "abcdef0123")
        self.assertTrue(ver["imprint_matches_expected"])
        self.assertTrue(ver["nonce_matches_expected"])
        self.assertTrue(ver["imprint_binding_verified"])
        self.assertIsNone(ver["cms_signature_verified"])

        # Malformed GeneralizedTime must NEVER echo attacker text into `errors`
        poisoned_tsr = tsr.replace(b"20261214083000Z", b"/CANARY/123456Z")
        ver_poison = parse_rfc3161_timestamp_response(poisoned_tsr, expected_sha256=digest, expected_nonce=nonce)
        self.assertFalse(ver_poison["imprint_binding_verified"])
        self.assertNotIn("/CANARY/123456Z", json.dumps(ver_poison))

        # Tampered digest & wrong nonce fail binding
        bad_digest = ("0" if digest[0] != "0" else "1") + digest[1:]
        self.assertFalse(parse_rfc3161_timestamp_response(tsr, expected_sha256=bad_digest, expected_nonce=nonce)["imprint_binding_verified"])
        self.assertFalse(parse_rfc3161_timestamp_response(tsr, expected_sha256=digest, expected_nonce=nonce + 1)["imprint_binding_verified"])

        # External TSR nonce-stripping MUST fail when envelope recorded a nonce, and pass when --no-offline-tsq
        with tempfile.TemporaryDirectory() as td:
            f_ev = Path(td) / "ev.bin"
            f_ev.write_bytes(b"rfc3161-ext-tsr-test")
            env_with_nonce = seal_evidence_path(f_ev, include_offline_tsq=True)
            env_no_nonce = seal_evidence_path(f_ev, include_offline_tsq=False)
            env_sha = env_with_nonce["envelope_sha256"]
            env_nonce = int(env_with_nonce["rfc3161"]["nonce"])
            good_ext_tsr = build_synthetic_rfc3161_response(env_sha, nonce=env_nonce)
            bad_nonce_ext_tsr = build_synthetic_rfc3161_response(env_sha, nonce=env_nonce + 99)
            stripped_nonce_tsr = build_synthetic_rfc3161_response(env_sha, nonce=None)

            self.assertTrue(verify_evidence_seal(env_with_nonce, tsr_bytes=good_ext_tsr)["verified"])
            self.assertFalse(verify_evidence_seal(env_with_nonce, tsr_bytes=bad_nonce_ext_tsr)["verified"])
            self.assertFalse(verify_evidence_seal(env_with_nonce, tsr_bytes=stripped_nonce_tsr)["verified"])
            self.assertTrue(verify_evidence_seal(env_no_nonce, tsr_bytes=stripped_nonce_tsr)["verified"])

            # Embedded tsr_base64 verification
            env_emb = copy.deepcopy(env_with_nonce)
            env_emb["rfc3161"]["tsr_base64"] = base64.b64encode(good_ext_tsr).decode("ascii")
            self.assertTrue(verify_evidence_seal(env_emb)["verified"])

        # PKIStatus = 2 (rejection) with statusString + failInfo BIT STRING (badAlg bit 0) + redaction masking
        rej_status = _der_encode_sequence(
            [
                _der_encode_integer(2),
                _der_encode_sequence([_der_tlv(0x0C, b"CANARY_TSA_PROSE_PROMPT_INJECTION")]),
                _der_tlv(0x03, b"\x07\x80"),  # bit 0 = badAlg
            ]
        )
        rej_tsr = _der_encode_sequence([rej_status])
        ver_rej = parse_rfc3161_timestamp_response(rej_tsr, expected_sha256=digest)
        self.assertTrue(ver_rej["valid_der"])
        self.assertEqual(ver_rej["pki_status"], 2)
        self.assertEqual(ver_rej["fail_info"], ["badAlg"])
        self.assertIn("CANARY_TSA_PROSE_PROMPT_INJECTION", ver_rej["status_strings"])
        red_rej = apply_seal_redaction(
            {
                "rfc3161_verification": ver_rej,
                "ed25519_verification_detail": "Good signature for /Users/secret/allowed_signers",
                "rfc3161": {"tsa_url": "https://internal-case-tsa.example/tsr"},
            },
            redact=True,
        )
        self.assertNotIn("CANARY_TSA_PROSE_PROMPT_INJECTION", json.dumps(red_rej))
        self.assertNotIn("/Users/secret", json.dumps(red_rej))
        self.assertNotIn("internal-case-tsa.example", json.dumps(red_rej))
        self.assertEqual(red_rej["rfc3161_verification"]["status_strings"], ["[REDACTED_TSA_STATUS_STRING]"])

        # Adversarial ASN.1 DER bombs safely rejected without crash
        deep_bomb = b"\x05\x00"
        for _ in range(40):
            deep_bomb = _der_tlv(0x30, deep_bomb)
        for bad_der in (
            b"",
            b"\x30\x80\x02\x01\x00\x00\x00",
            b"\x30\x81\x01\x00",
            b"\x30\x82\x00\x01\x00",
            tsr + b"\x00",
            deep_bomb,
        ):
            r = parse_rfc3161_timestamp_response(bad_der, expected_sha256=digest)
            self.assertFalse(r["imprint_binding_verified"])
            self.assertTrue(r["errors"])

        # Anti-SSRF URL validation (including NAT64, trailing dot, invalid port, zero host reflection)
        self.assertEqual(validate_public_tsa_url("digicert", resolve_dns=False), "https://timestamp.digicert.com")
        self.assertEqual(validate_public_tsa_url("freetsa", resolve_dns=False), "https://freetsa.org/tsr")
        cgnat_ip = str(ipaddress.IPv4Address(0x64400001))
        for bad_url in (
            "http://timestamp.digicert.com",
            "https://localhost/tsr",
            "https://localhost./tsr",
            "https://127.0.0.1/tsr",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/tsr",
            "https://[::1]/tsr",
            "https://[64:ff9b::169.254.169.254]/tsr",
            f"https://{cgnat_ip}/tsr",
            "https://timestamp.digicert.com:8443/tsr",
            "https://timestamp.digicert.com:notaport/tsr",
            "https://user:secret@timestamp.digicert.com/tsr",
        ):
            with self.assertRaises(SafeDiagnosticError, msg=f"SSRF URL should be blocked: {bad_url}"):
                validate_public_tsa_url(bad_url, resolve_dns=False)

    def test_03_ed25519_sshsig_e2e_rsa_rejection_and_key_clobber_guard(self) -> None:
        ssh_keygen = shutil.which("ssh-keygen")
        if not ssh_keygen:
            self.skipTest("System ssh-keygen not available on PATH")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_priv = root / "analyst_ed25519"
            proc = subprocess.run(  # nosec B603
                [ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-C", "analyst@example.test", "-f", str(key_priv)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"ssh-keygen failed: {proc.stderr}")
            pub_parts = (root / "analyst_ed25519.pub").read_text(encoding="utf-8").strip().split()
            allowed = root / "allowed_signers"
            allowed.write_text(f"analyst@example.test {pub_parts[0]} {pub_parts[1]}\n", encoding="utf-8")

            ev_file = root / "signed_evidence.txt"
            ev_file.write_bytes(b"Chain-of-custody signed artifact payload\n")
            seal_file = root / "signed_seal.json"

            # Private-key clobber guard: --output pointing to --ed25519-key MUST fail even with --allow-overwrite
            rc_clob, _, _ = _run_cli(
                ["seal", str(ev_file), "--ed25519-key", str(key_priv), "--output", str(key_priv), "--allow-overwrite"]
            )
            self.assertEqual(rc_clob, 2)
            self.assertIn("BEGIN OPENSSH PRIVATE KEY", key_priv.read_text(encoding="utf-8"))

            # Non-Ed25519 (RSA) key MUST be rejected rather than mislabeled as Ed25519
            rsa_priv = root / "legacy_rsa"
            p_rsa = subprocess.run(  # nosec B603
                [ssh_keygen, "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(rsa_priv)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if p_rsa.returncode == 0:
                rc_rsa, _, _ = _run_cli(["seal", str(ev_file), "--ed25519-key", str(rsa_priv)])
                self.assertEqual(rc_rsa, 2)

            rc_s, _, err_s = _run_cli(
                ["seal", str(ev_file), "--ed25519-key", str(key_priv), "--output", str(seal_file)]
            )
            self.assertEqual(rc_s, 0, err_s)

            rc_v, out_v, err_v = _run_cli(
                [
                    "verify-seal",
                    str(seal_file),
                    "--target",
                    str(ev_file),
                    "--allowed-signers",
                    str(allowed),
                    "--signer-identity",
                    "analyst@example.test",
                ]
            )
            self.assertEqual(rc_v, 0, err_v)
            v_obj = json.loads(out_v)
            self.assertTrue(v_obj["verified"])
            self.assertTrue(v_obj["ed25519_signature_verified"])
            # Masked mode must scrub signer identity & paths from ed25519_verification_detail
            self.assertEqual(v_obj["ed25519_verification_detail"], "[REDACTED_VERIFICATION_DETAIL]")
            self.assertNotIn("analyst@example.test", out_v)

            # Forged envelope (attacker modifies file AND recomputes envelope_sha256 without private key)
            forged = json.loads(seal_file.read_text(encoding="utf-8"))
            forged["items"][0]["sha256"] = "0" * 64
            forged["items"][0]["pre_read_sha256"] = "0" * 64
            forged["items"][0]["post_read_sha256"] = "0" * 64
            forged["envelope_sha256"] = hashlib.sha256(canonical_envelope_core_bytes(forged["items"])).hexdigest()
            forged_path = root / "forged_seal.json"
            forged_path.write_text(json.dumps(forged), encoding="utf-8")

            rc_f, out_f, _ = _run_cli(
                [
                    "verify-seal",
                    str(forged_path),
                    "--allowed-signers",
                    str(allowed),
                    "--signer-identity",
                    "analyst@example.test",
                ]
            )
            self.assertEqual(rc_f, 1)
            f_obj = json.loads(out_f)
            self.assertFalse(f_obj["verified"])
            self.assertTrue(f_obj["envelope_digest_verified"])
            self.assertFalse(f_obj["ed25519_signature_verified"])

    def test_04_webp_and_mp4_mov_structural_containers_edge_cases_and_airlock(self) -> None:
        # 1. Valid WebP
        webp_raw = build_valid_webp_with_xmp_and_iccp("Adobe Photoshop 25.0", "Display P3")
        w_res = inspect_media_container(webp_raw, label="CANARY_WEBP_NAME.webp")
        self.assertTrue(w_res["valid_container"])
        self.assertEqual(w_res["format"], "WEBP")
        self.assertTrue(w_res["has_iccp"])
        self.assertTrue(w_res["has_xmp"])
        self.assertEqual(w_res["structural_anomalies"], [])
        self.assertTrue(w_res["icc_profiles"][0]["valid_icc_header"])
        self.assertEqual(w_res["icc_profiles"][0]["description_hint"], "Display P3")
        self.assertIn("Adobe Photoshop", w_res["software_tool_cues"])

        # WebP malformed VP8X (5 bytes), non-zero pad byte, trailing bytes, truncation
        bad_vp8x = b"RIFF" + struct.pack("<I", 4 + 8 + 6 + 8 + 6) + b"WEBPVP8X" + struct.pack("<I", 5) + b"\x00" * 6 + b"VP8L" + struct.pack("<I", 5) + b"\x2f\x00\x00\x00\x00\x01"
        bad_w_res = inspect_media_container(bad_vp8x, label="bad_vp8x.webp")
        self.assertFalse(bad_w_res["valid_container"])
        self.assertIn("webp_nonzero_alignment_pad_byte", bad_w_res["structural_anomalies"])
        self.assertFalse(inspect_media_container(webp_raw + b"\x00\x00", label="trail.webp")["valid_container"])
        self.assertFalse(inspect_media_container(webp_raw[:-4], label="trunc.webp")["valid_container"])

        # Auto-detect anti-FP: plaintext with "dash" at offset 8 MUST be UNKNOWN, not MP4!
        self.assertEqual(inspect_media_container(b"01234567dashboard_report.txt")["format"], "UNKNOWN")

        # 2. Valid MP4 with mvhd v0 + ilst ©too + Adobe XMP uuid
        mp4_raw = build_valid_mp4_with_mvhd_and_xmp(
            encoder_tool="Lavf60.16.100",
            creation_utc="2026-01-15T10:00:00Z",
            modification_utc="2026-01-15T10:05:00Z",
        )
        m_res = inspect_media_container(mp4_raw, label="CANARY_VIDEO_NAME.mp4")
        self.assertTrue(m_res["valid_container"])
        self.assertEqual(m_res["format"], "MP4")
        self.assertEqual(m_res["mvhd"]["creation_time_utc"], "2026-01-15T10:00:00Z")
        self.assertEqual(m_res["mvhd"]["modification_time_utc"], "2026-01-15T10:05:00Z")
        self.assertEqual(m_res["xmp_uuid_boxes"], 1)
        self.assertIn("Lavf60.16.100", m_res["encoder_tags"])

        # Empty ISO BMFF FullBox meta + ©swr data unwrap + binary cover art ignored + QuickTime Pascal hdlr
        def _box(bt: bytes, body: bytes) -> bytes:
            return struct.pack(">I4s", 8 + len(body), bt) + body

        mov_ftyp = _box(b"ftyp", b"qt  " + struct.pack(">I", 0) + b"qt  ")
        mvhd_v1_zero = _box(b"mvhd", struct.pack(">B3sQQIQ", 1, b"\x00\x00\x00", 0, 0, 1000, 2000) + (b"\x00" * 80))
        empty_meta = _box(b"meta", b"\x00\x00\x00\x00")
        swr_data = _box(b"\xa9swr", _box(b"data", struct.pack(">II", 1, 0) + b"QuickTime 10.5"))
        jpeg_art = _box(b"data", struct.pack(">II", 13, 0) + b"\xff\xd8BINARY_JPEG_ART")
        ilst_mix = _box(b"ilst", swr_data + _box(b"\x00\x00\x00\x01", jpeg_art))
        meta_full = _box(b"meta", b"\x00\x00\x00\x00" + ilst_mix)
        hdlr_pascal = _box(b"hdlr", b"\x00" * 8 + b"vide" + b"\x00" * 12 + bytes([16]) + b"Core Media Video")
        mov_moov = _box(b"moov", mvhd_v1_zero + hdlr_pascal + empty_meta + _box(b"udta", meta_full))
        tail_zero_size = struct.pack(">I4s", 0, b"free") + b"PAD"
        mov_res = inspect_media_container(mov_ftyp + mov_moov + tail_zero_size, label="clip.mov")
        self.assertTrue(mov_res["valid_container"])
        self.assertEqual(mov_res["format"], "MOV")
        self.assertIn("mvhd_epoch_zero_timestamps", mov_res["structural_anomalies"])
        self.assertIn("QuickTime 10.5", mov_res["encoder_tags"])
        self.assertNotIn("BINARY_JPEG_ART", json.dumps(mov_res["encoder_tags"]))
        self.assertIn("vide:Core Media Video", mov_res["handlers"])

        # Unsupported mvhd v7 MUST fail valid_container=False
        bad_mvhd_v7 = _box(b"mvhd", struct.pack(">B3sIIII", 7, b"\x00\x00\x00", 0, 0, 1000, 1000))
        v7_res = inspect_media_container(mov_ftyp + _box(b"moov", bad_mvhd_v7), label="v7.mp4")
        self.assertFalse(v7_res["valid_container"])

        # Complete masked-mode airlock: ZERO sha256, size_bytes, UTC timestamps, tool cues, or custom FourCCs!
        m_snap = copy.deepcopy(m_res)
        m_red = apply_media_redaction(m_res, redact=True)
        self.assertEqual(m_res, m_snap)
        self.assertEqual(m_red["artifact"], "[REDACTED_MEDIA_LABEL]")
        self.assertEqual(m_red["sha256"], "[OMITTED_IN_MASKED_MODE]")
        self.assertIsNone(m_red["size_bytes"])
        self.assertEqual(m_red["mvhd"]["creation_time_utc"], "[REDACTED_MEDIA_TIMESTAMP]")
        self.assertIsNone(m_red["mvhd"]["creation_time_raw"])
        self.assertTrue(m_red["encoder_tags"][0].startswith("[REDACTED_HMAC:"))
        self.assertTrue(m_red["software_tool_cues"][0].startswith("[REDACTED_HMAC:"))
        self.assertNotIn("Lavf60.16.100", json.dumps(m_red))
        self.assertNotIn(m_res["sha256"], json.dumps(m_red))

        w_red = apply_media_redaction(w_res, redact=True)
        self.assertEqual(w_red["sha256"], "[OMITTED_IN_MASKED_MODE]")
        self.assertIsNone(w_red["icc_profiles"][0]["source_offset"])
        self.assertTrue(w_red["icc_profiles"][0]["description_hint"].startswith("[REDACTED_HMAC:"))
        self.assertTrue(w_red["software_tool_cues"][0].startswith("[REDACTED_HMAC:"))
        self.assertNotIn("Adobe Photoshop", json.dumps(w_red))

        with tempfile.TemporaryDirectory() as td:
            mp4_p = Path(td) / "CANARY_CLI_MEDIA_991.mp4"
            mp4_p.write_bytes(mp4_raw)
            rc_m, out_m, _ = _run_cli(["inspect-media", str(mp4_p)])
            self.assertEqual(rc_m, 0)
            self.assertNotIn("CANARY_CLI_MEDIA_991", out_m)
            self.assertNotIn(m_res["sha256"], out_m)
            self.assertNotIn("Lavf60.16.100", out_m)

    def test_05_case_uco_jsonld_and_timesketch_jsonl_exporters(self) -> None:
        # Reject non-dict JSON inputs cleanly
        with self.assertRaises(SafeDiagnosticError):
            export_case_uco_jsonld([])  # type: ignore[arg-type]
        with self.assertRaises(SafeDiagnosticError):
            export_timesketch_jsonl([])  # type: ignore[arg-type]

        # Non-seal report (`acquisition_manifest` mapping): ZERO "unknown" hexBinary, ZERO "1970-01-01"
        png_raw = build_valid_png_with_iccp("Display P3", "APPL")
        img_cli_rep = {
            "acquisition_manifest": build_acquisition_manifest(png_raw, "invoice_scan.png", redact=False),
            "image_container_analysis": inspect_image_container(png_raw, "invoice_scan.png"),
        }
        img_case_raw = export_case_uco_jsonld(img_cli_rep, redact=False)
        img_case_str = json.dumps(img_case_raw)
        self.assertNotIn("unknown", img_case_str)
        self.assertNotIn("1970-01-01", img_case_str)
        self.assertIn("uco-vocabulary:HashNameVocab", img_case_str)
        self.assertIn(hashlib.sha256(png_raw).hexdigest(), img_case_str)

        img_case_red = export_case_uco_jsonld(img_cli_rep, redact=True)
        self.assertNotIn(hashlib.sha256(png_raw).hexdigest(), json.dumps(img_case_red))
        self.assertNotIn("invoice_scan.png", json.dumps(img_case_red))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f_ev = root / "CANARY_CASE_FILE.txt"
            f_ev.write_bytes(b"Deterministic CASE/UCO and Timesketch export vector")
            seal_env = seal_evidence_path(f_ev)
            tsr = build_synthetic_rfc3161_response(
                seal_env["envelope_sha256"],
                nonce=int(seal_env["rfc3161"]["nonce"]),
                gen_time_utc="2026-12-14T09:00:00Z",
            )
            seal_env["rfc3161"]["verification"] = parse_rfc3161_timestamp_response(
                tsr,
                expected_sha256=seal_env["envelope_sha256"],
                expected_nonce=int(seal_env["rfc3161"]["nonce"]),
            )
            seal_path = root / "seal.json"
            seal_path.write_text(json.dumps(seal_env), encoding="utf-8")

            # Bit-for-bit deterministic CASE / UCO 1.3.0 JSON-LD + zero hash/path/size leak in masked mode
            c1 = export_case_uco_jsonld(seal_env, redact=True)
            c2 = export_case_uco_jsonld(seal_env, redact=True)
            self.assertEqual(json.dumps(c1, sort_keys=True), json.dumps(c2, sort_keys=True))
            self.assertEqual(c1["@context"], CASE_UCO_CONTEXT)
            self.assertNotIn("CANARY_CASE_FILE.txt", json.dumps(c1))
            self.assertNotIn(seal_env["envelope_sha256"], json.dumps(c1))

            # Timesketch JSONL epistemic honesty on RFC 3161 trust label
            ts_evs = build_timesketch_events(seal_env, redact=True)
            rfc_ev = [e for e in ts_evs if e["data_type"] == "starshield:evidence:rfc3161"][0]
            self.assertEqual(rfc_ev["timestamp_desc"], "RFC 3161 Imprint-Bound genTime (CMS Unverified)")
            self.assertNotIn(seal_env["envelope_sha256"], json.dumps(ts_evs))

            # Unverified / failed imprint MUST NOT be labeled Trusted; only CMS-verified gets Trusted
            bad_rfc_rep = copy.deepcopy(seal_env)
            bad_rfc_rep["rfc3161"]["verification"]["imprint_binding_verified"] = False
            bad_ev = [e for e in build_timesketch_events(bad_rfc_rep) if e["data_type"] == "starshield:evidence:rfc3161"][0]
            self.assertEqual(bad_ev["timestamp_desc"], "RFC 3161 Unverified genTime")

            trusted_rep = copy.deepcopy(seal_env)
            trusted_rep["rfc3161"]["verification"]["cms_signature_verified"] = True
            tr_ev = [e for e in build_timesketch_events(trusted_rep) if e["data_type"] == "starshield:evidence:rfc3161"][0]
            self.assertEqual(tr_ev["timestamp_desc"], "RFC 3161 Trusted Timestamp")

            # Garbage string ending with 'Z' MUST be dropped by strict ISO-8601 parser
            garbage_ts = {"schema_version": SEAL_SCHEMA_VERSION, "sealed_completed_utc": "NOT_A_TIME/CANARYZ"}
            self.assertEqual(export_timesketch_jsonl(garbage_ts), "")

            # LevelDB WAL records MUST preserve real `leveldb_sequence_number` AND epoch-ms `deletetime`!
            wal_parsed = parse_leveldb_wal(build_synthetic_leveldb_wal_bytes())
            wal_evs = build_timesketch_events({"leveldb_wal_analysis": wal_parsed}, redact=True)
            soft_del_evs = [e for e in wal_evs if e["data_type"] == "starshield:leveldb:soft_delete"]
            self.assertEqual(len(soft_del_evs), 2)
            self.assertNotIn("seq=None", json.dumps(wal_evs))
            self.assertEqual(soft_del_evs[0]["leveldb_sequence_number"], 1001)
            self.assertEqual(soft_del_evs[0]["datetime"], "2025-03-18T10:10:00Z")

            # CLI export-case & export-timesketch atomic --output
            out_case = root / "graph.jsonld"
            out_ts = root / "timeline.jsonl"
            rc_c, _, _ = _run_cli(["export-case", str(seal_path), "--output", str(out_case)])
            rc_t, _, _ = _run_cli(["export-timesketch", str(seal_path), "--output", str(out_ts)])
            self.assertEqual(rc_c, 0)
            self.assertEqual(rc_t, 0)
            self.assertEqual(stat.S_IMODE(os.stat(out_case).st_mode), 0o600)
            rc_c2, _, _ = _run_cli(["export-case", str(seal_path), "--output", str(out_case)])
            self.assertEqual(rc_c2, 2)

    def test_06_mcp_10_tools_offline_airlock_and_self_verifying_demo(self) -> None:
        by_name = {t["name"]: t for t in MCP_TOOLS}
        self.assertEqual(len(by_name), 11)
        self.assertIn("starshield_verify_seal", by_name)
        self.assertIn("starshield_inspect_media_container", by_name)
        self.assertIn("starshield_ingest_velo_zip", by_name)
        self.assertTrue(
            by_name["starshield_inspect_media_container"]["description"].startswith(
                "CONTAINER STRUCTURE OBSERVATION ONLY"
            )
        )
        for name, tool in by_name.items():
            self.assertNotIn("tsa_url", tool["inputSchema"]["properties"])
            self.assertNotIn("ed25519", name.lower())
            self.assertNotIn("detoken", name.lower())
            self.assertNotIn("shred", name.lower())
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertFalse(tool["annotations"]["openWorldHint"])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ev_f = root / "CANARY_MCP_SEAL_DOC.txt"
            ev_f.write_bytes(b"mcp-verify-seal-clean-room")
            seal_env = seal_evidence_path(ev_f)
            seal_p = root / "CANARY_MCP_SEAL_ENV.json"
            seal_p.write_text(json.dumps(seal_env), encoding="utf-8")

            webp_raw = build_valid_webp_with_xmp_and_iccp("Adobe Photoshop 25.0", "Display P3")
            webp_sha = hashlib.sha256(webp_raw).hexdigest()
            webp_p = root / "CANARY_MCP_WEBP.webp"
            webp_p.write_bytes(webp_raw)

            reqs = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "starshield_verify_seal",
                        "arguments": {"seal_path": str(seal_p), "target_path": str(ev_f)},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "starshield_verify_seal",
                        "arguments": {
                            "seal_path": str(seal_p),
                            "target_path": str(root / "CANARY_MISSING_MCP_TARGET_44"),
                        },
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "starshield_inspect_media_container",
                        "arguments": {"media_path": str(webp_p)},
                    },
                },
            ]
            in_s = io.BytesIO(b"\n".join(json.dumps(r).encode("utf-8") for r in reqs) + b"\n")
            out_s = io.BytesIO()
            rc = run_mcp_stdio_server(redact=True, instream=in_s, outstream=out_s)
            self.assertEqual(rc, 0)
            transcript = out_s.getvalue().decode("utf-8")
            for forbidden in (
                "CANARY_MCP_SEAL_DOC",
                "CANARY_MCP_SEAL_ENV",
                "CANARY_MISSING_MCP_TARGET_44",
                "CANARY_MCP_WEBP",
                seal_env["envelope_sha256"],
                webp_sha,
                "Adobe Photoshop",
                "--unredacted",
            ):
                self.assertNotIn(forbidden, transcript)

            resps = [json.loads(ln) for ln in transcript.strip().splitlines()]
            r1 = json.loads(resps[0]["result"]["content"][0]["text"])
            r2 = json.loads(resps[1]["result"]["content"][0]["text"])
            r3 = json.loads(resps[2]["result"]["content"][0]["text"])
            self.assertTrue(r1["seal_verification"]["verified"])
            self.assertTrue(r1["seal_verification"]["disk_verified"])
            self.assertFalse(r2["seal_verification"]["verified"])
            self.assertTrue(r3["media_container_analysis"]["valid_container"])
            self.assertEqual(r3["media_container_analysis"]["sha256"], "[OMITTED_IN_MASKED_MODE]")

        # Verify v0.5.0 demo engines AND that unredacted demo_seal passes verify_evidence_seal!
        demo_masked = build_demo_report(redact=True)
        self.assertTrue(demo_masked["engine_4c_structural_webp_and_mp4_metadata"]["webp"]["valid_container"])
        self.assertTrue(demo_masked["engine_4c_structural_webp_and_mp4_metadata"]["mp4"]["valid_container"])
        self.assertTrue(
            demo_masked["engine_6_evidence_seal_and_rfc3161"]["rfc3161"]["verification"]["imprint_binding_verified"]
        )
        self.assertNotIn("--unredacted", json.dumps(demo_masked))

        demo_raw = build_demo_report(redact=False)
        demo_ver = verify_evidence_seal(demo_raw["engine_6_evidence_seal_and_rfc3161"])
        self.assertTrue(demo_ver["verified"], f"Demo seal failed self-verification: {demo_ver}")
        self.assertTrue(demo_ver["envelope_digest_verified"])
        self.assertTrue(demo_ver["rfc3161_verification"]["imprint_binding_verified"])

    def test_07_rfc3161_mocked_tsa_client_openssl_cms_and_der_matrix(self) -> None:
        import urllib.error
        from unittest import mock

        from starshield.evidence_seal import (
            OID_SIGNED_DATA,
            OID_TST_INFO,
            _der_encode_boolean,
            _der_encode_null,
            _der_encode_octet_string,
            _ensure_valid_utf8_filename,
            _extract_sshsig_pubkey_type,
            _is_blocked_ip,
            request_rfc3161_timestamp,
            verify_canonical_bytes_ed25519,
            verify_rfc3161_openssl_cms,
        )

        # 1. IPv6 6to4 / Teredo / IPv4-mapped anti-SSRF checks
        self.assertTrue(_is_blocked_ip(ipaddress.IPv6Address("::ffff:127.0.0.1")))
        self.assertTrue(_is_blocked_ip(ipaddress.IPv6Address("2002:7f00:0001::1")))
        self.assertTrue(_is_blocked_ip(ipaddress.IPv6Address("2001:0000:4136:e378:8000:63bf:3fff:fdd2")))

        # 2. Mocked DNS resolution & pinned HTTPS client paths
        digest = hashlib.sha256(b"mocked-tsa-client-vector").hexdigest()
        fake_pub_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]
        fake_priv_dns = [(2, 1, 6, "", ("127.0.0.1", 443))]

        with mock.patch("starshield.evidence_seal.socket.getaddrinfo", return_value=fake_priv_dns):
            with self.assertRaises(SafeDiagnosticError):
                validate_public_tsa_url("https://tsa.example.test/tsr", resolve_dns=True)
        with mock.patch("starshield.evidence_seal.socket.getaddrinfo", side_effect=OSError("nxdomain")):
            with self.assertRaises(SafeDiagnosticError):
                validate_public_tsa_url("https://nxdomain.example.test/tsr", resolve_dns=True)

        class _FakeResp:
            def __init__(self, body: bytes, status: int = 200) -> None:
                self._body = body
                self.status = status

            def read(self, n: int = -1) -> bytes:
                return self._body[:n] if n >= 0 else self._body

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        def _fake_open_ok(self_opener: object, req: object, timeout: float = 15.0) -> _FakeResp:
            tsq_raw = getattr(req, "data", b"")
            # Extract nonce from request DER (last INTEGER before optional BOOLEAN)
            from starshield.evidence_seal import _der_decode_integer, _der_parse_root

            req_root = _der_parse_root(tsq_raw, recurse=True)
            req_nonce = next(
                _der_decode_integer(ch["value"]) for ch in req_root["children"][2:] if ch["tag"] == 0x02
            )
            return _FakeResp(build_synthetic_rfc3161_response(digest, nonce=req_nonce), status=200)

        with (
            mock.patch("starshield.evidence_seal.socket.getaddrinfo", return_value=fake_pub_dns),
            mock.patch("urllib.request.OpenerDirector.open", new=_fake_open_ok),
        ):
            res_ok = request_rfc3161_timestamp(digest, "digicert")
            self.assertEqual(res_ok["http_status"], 200)
            self.assertTrue(res_ok["blind_hash_only_transmitted"])
            self.assertTrue(res_ok["verification"]["imprint_binding_verified"])

        for bad_resp in (
            _FakeResp(b"not-der", status=500),
            _FakeResp(b"X" * (1024 * 1024 + 10), status=200),
            _FakeResp(b"not-der-200", status=200),
        ):
            with (
                mock.patch("starshield.evidence_seal.socket.getaddrinfo", return_value=fake_pub_dns),
                mock.patch("urllib.request.OpenerDirector.open", return_value=bad_resp),
            ):
                with self.assertRaises(SafeDiagnosticError):
                    request_rfc3161_timestamp(digest, "freetsa")

        with (
            mock.patch("starshield.evidence_seal.socket.getaddrinfo", return_value=fake_pub_dns),
            mock.patch("urllib.request.OpenerDirector.open", side_effect=urllib.error.URLError("down")),
        ):
            with self.assertRaises(SafeDiagnosticError):
                request_rfc3161_timestamp(digest, "freetsa")

        # 3. Full positional TSTInfo (accuracy, ordering=TRUE, nonce, tsa[0], extensions[1]) + SignedData certs/CRLs
        alg_no_null = _der_encode_sequence([_der_encode_oid(OID_SHA256)])
        msg_imp = _der_encode_sequence([alg_no_null, _der_encode_octet_string(bytes.fromhex(digest))])
        full_tst = _der_encode_sequence(
            [
                _der_encode_integer(1),
                _der_encode_oid("1.3.6.1.4.1.55555.2"),
                msg_imp,
                _der_encode_integer(0x0A),  # odd hex nibble padded to "0a"
                _der_tlv(0x18, b"20261214100000Z"),
                _der_encode_sequence([_der_encode_integer(1)]),  # accuracy
                _der_encode_boolean(True),  # ordering
                _der_encode_integer(777),  # nonce
                _der_tlv(0xA0, b"\x04\x03tsa"),  # tsa [0]
                _der_tlv(0xA1, b"\x30\x00"),  # extensions [1]
            ]
        )
        eci = _der_encode_sequence([_der_encode_oid(OID_TST_INFO), _der_tlv(0xA0, _der_encode_octet_string(full_tst))])
        sd = _der_encode_sequence(
            [
                _der_encode_integer(3),
                _der_tlv(0x31, alg_no_null),
                eci,
                _der_tlv(0xA0, _der_encode_sequence([_der_encode_null()])),  # 1 cert stub
                _der_tlv(0xA1, _der_encode_sequence([_der_encode_null()])),  # 1 crl stub
                _der_tlv(0x31, _der_encode_sequence([_der_encode_integer(1)])),  # 1 signerInfo stub
            ]
        )
        full_tsr = _der_encode_sequence(
            [
                _der_encode_sequence([_der_encode_integer(0)]),
                _der_encode_sequence([_der_encode_oid(OID_SIGNED_DATA), _der_tlv(0xA0, sd)]),
            ]
        )
        ver_full = parse_rfc3161_timestamp_response(full_tsr, expected_sha256=digest, expected_nonce=777)
        self.assertTrue(ver_full["imprint_binding_verified"])
        self.assertEqual(ver_full["certificate_count"], 1)
        self.assertEqual(ver_full["signer_count"], 1)
        self.assertEqual(ver_full["serial_number_hex"], "0a")

        # Out-of-order TSTInfo (nonce before ordering) & non-NULL AlgorithmIdentifier parameter rejected
        bad_order_tst = _der_encode_sequence(
            [
                _der_encode_integer(1),
                _der_encode_oid("1.3.6.1.4.1.55555.2"),
                msg_imp,
                _der_encode_integer(1),
                _der_tlv(0x18, b"20261214100000Z"),
                _der_encode_integer(777),
                _der_encode_boolean(True),
            ]
        )
        bad_order_eci = _der_encode_sequence([_der_encode_oid(OID_TST_INFO), _der_tlv(0xA0, _der_encode_octet_string(bad_order_tst))])
        bad_order_sd = _der_encode_sequence([_der_encode_integer(3), _der_tlv(0x31, alg_no_null), bad_order_eci, _der_tlv(0x31, b"")])
        bad_order_tsr = _der_encode_sequence(
            [
                _der_encode_sequence([_der_encode_integer(0)]),
                _der_encode_sequence([_der_encode_oid(OID_SIGNED_DATA), _der_tlv(0xA0, bad_order_sd)]),
            ]
        )
        self.assertFalse(parse_rfc3161_timestamp_response(bad_order_tsr, expected_sha256=digest, expected_nonce=777)["imprint_binding_verified"])

        # 4. OpenSSL CMS verify error & timeout paths + SSHSIG parser edge cases
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ca_f = root / "dummy_ca.pem"
            ca_f.write_text("-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----\n", encoding="utf-8")
            sym_ca = root / "sym_ca.pem"
            sym_ca.symlink_to(ca_f)

            self.assertFalse(verify_rfc3161_openssl_cms(b"x" * (1024 * 1024 + 5), digest, ca_f)[0])
            self.assertFalse(verify_rfc3161_openssl_cms(full_tsr, "badhex", ca_f)[0])
            self.assertFalse(verify_rfc3161_openssl_cms(full_tsr, digest, root / "missing.pem")[0])
            self.assertFalse(verify_rfc3161_openssl_cms(full_tsr, digest, sym_ca)[0])
            self.assertFalse(verify_rfc3161_openssl_cms(full_tsr, digest, ca_f, untrusted_chain_file=sym_ca)[0])
            self.assertFalse(verify_rfc3161_openssl_cms(full_tsr, digest, ca_f)[0])
            with mock.patch("starshield.evidence_seal.subprocess.run", side_effect=subprocess.TimeoutExpired("openssl", 15)):
                self.assertFalse(verify_rfc3161_openssl_cms(full_tsr, digest, ca_f)[0])

            # Verify envelope with embedded TSR + failing CA marks cms_signature_verified=False & verified=False
            ev_f = root / "ev.txt"
            ev_f.write_bytes(b"openssl-cms-test")
            env_cms = seal_evidence_path(ev_f)
            tsr_cms = build_synthetic_rfc3161_response(env_cms["envelope_sha256"], nonce=int(env_cms["rfc3161"]["nonce"]))
            env_cms["rfc3161"]["tsr_base64"] = base64.b64encode(tsr_cms).decode("ascii")
            ver_cms = verify_evidence_seal(env_cms, tsa_ca_file=ca_f)
            self.assertFalse(ver_cms["verified"])
            self.assertFalse(ver_cms["rfc3161_verification"]["cms_signature_verified"])
            red_cms = apply_seal_redaction(ver_cms, redact=True)
            self.assertEqual(red_cms["rfc3161_verification"]["cms_verification_note"], "[REDACTED_OPENSSL_DETAIL]")

            # Empty directory with tsa_url rejected; invalid max_mb & surrogate filename rejected
            empty_d = root / "empty_dir"
            empty_d.mkdir()
            with self.assertRaises(SafeDiagnosticError):
                seal_evidence_path(empty_d, tsa_url="digicert")
            with self.assertRaises(SafeDiagnosticError):
                seal_evidence_path(ev_f, max_mb=0)
            with self.assertRaises(SafeDiagnosticError):
                _ensure_valid_utf8_filename("bad_\udcff_name")

            # Verify edge envelopes (non-dict, non-list, bad base64, missing ed25519 sig, malformed SSHSIG)
            self.assertFalse(verify_evidence_seal("not-dict")["verified"])  # type: ignore[arg-type]
            self.assertFalse(verify_evidence_seal({"schema_version": SEAL_SCHEMA_VERSION, "items": "bad"})["verified"])
            self.assertIsNone(_extract_sshsig_pubkey_type("not-an-sshsig"))
            self.assertFalse(verify_canonical_bytes_ed25519(b"abc", "bad-sig", ca_f, "id@example.test")[0])
            env_bad_b64 = copy.deepcopy(env_cms)
            env_bad_b64["rfc3161"]["tsr_base64"] = "!!!not-base64!!!"
            self.assertFalse(verify_evidence_seal(env_bad_b64)["verified"])
            self.assertFalse(verify_evidence_seal(env_cms, allowed_signers_file=ca_f, signer_identity="a@b.test")["verified"])

    def test_08_media_containers_vp8x_mvhd_tkhd_qt_meta_and_largesize_matrix(self) -> None:
        def _ck(fourcc: bytes, body: bytes) -> bytes:
            pad = b"\x00" if (len(body) & 1) else b""
            return fourcc + struct.pack("<I", len(body)) + body + pad

        def _box(bt: bytes, body: bytes) -> bytes:
            return struct.pack(">I4s", 8 + len(body), bt) + body

        # 1. WebP edge cases: riff_declared < 4, duplicate VP8X, VP8X flag mismatches, EXIF/ALPH/ANIM, custom FourCC
        self.assertFalse(inspect_media_container(b"RIFF\x02\x00\x00\x00WEBP1234")["valid_container"])
        vp8x_all_flags = bytes([0x3E | 0x80, 0, 0, 0, 1, 0, 0, 1, 0, 0])  # reserved bit + all ext flags
        bad_icc = bytearray(128)
        bad_icc[36:40] = b"NOPE"
        w_body = (
            b"WEBP"
            + _ck(b"VP8X", vp8x_all_flags)
            + _ck(b"ICCP", bytes(bad_icc))
            + _ck(b"EXIF", b"Exif\x00\x00GIMP 2.10")
            + _ck(b"ALPH", b"\x00\x00")
            + _ck(b"ANIM", b"\x00" * 6)
            + _ck(b"CUST", b"custom")
            + _ck(b"VP8L", b"\x2f\x00\x00\x00\x00")
        )
        w_full = b"RIFF" + struct.pack("<I", len(w_body)) + w_body
        w_res = inspect_media_container(w_full, label="flags.webp")
        self.assertTrue(w_res["valid_container"])
        self.assertIn("vp8x_nonzero_reserved_bits", w_res["structural_anomalies"])
        self.assertIn("vp8x_xmp_flag_chunk_mismatch", w_res["structural_anomalies"])
        w_red = apply_media_redaction(w_res, redact=True)
        self.assertIn("[REDACTED_FOURCC]", w_red["chunk_sequence"])
        self.assertNotIn("NOPE", json.dumps(w_red))

        # Extended chunk without VP8X anomaly
        w_novp8x_body = b"WEBP" + _ck(b"EXIF", b"Exif\x00\x00") + _ck(b"VP8L", b"\x2f\x00\x00\x00\x00")
        w_novp8x = inspect_media_container(b"RIFF" + struct.pack("<I", len(w_novp8x_body)) + w_novp8x_body)
        self.assertIn("extended_chunks_present_without_vp8x", w_novp8x["structural_anomalies"])

        # 2. MP4/MOV edge cases: 64-bit largesize box, tkhd v0 + v1, QuickTime unversioned meta + udta ©too, custom brand
        ftyp_custom = _box(b"ftyp", b"XBOX" + struct.pack(">I", 0) + b"isomCUST")
        mvhd_v1_valid = _box(
            b"mvhd",
            struct.pack(">B3sQQIQ", 1, b"\x00\x00\x00", 3_850_000_000, 3_850_000_120, 1000, 3000) + (b"\x00" * 80),
        )
        tkhd_v0 = _box(b"tkhd", struct.pack(">B3sIIII", 0, b"\x00\x00\x00", 3_850_000_000, 3_850_000_060, 1, 0) + b"\x00" * 4)
        tkhd_v1 = _box(b"tkhd", struct.pack(">B3sQQII", 1, b"\x00\x00\x00", 3_850_000_000, 3_850_000_060, 2, 0) + b"\x00" * 4)
        qt_udta_too = _box(b"\xa9too", struct.pack(">HH", 11, 0) + b"HandBrake 1")
        qt_meta_unver = _box(b"meta", _box(b"hdlr", b"\x00" * 8 + b"mdir" + b"\x00" * 12 + b"appl\x00") + _box(b"ilst", _box(b"\x00\x00\x00\x01", _box(b"data", struct.pack(">II", 1, 0) + b"CapCut 4.0"))))
        large_free_payload = b"\x00" * 8
        large_free = struct.pack(">I4sQ", 1, b"free", 16 + len(large_free_payload)) + large_free_payload
        custom_top = _box(b"ZTOP", b"1234")
        moov = _box(b"moov", mvhd_v1_valid + _box(b"trak", tkhd_v0) + _box(b"trak", tkhd_v1) + _box(b"udta", qt_udta_too + qt_meta_unver))
        mp4_rich = ftyp_custom + moov + large_free + custom_top
        r_rich = inspect_media_container(mp4_rich, label="rich.mp4")
        self.assertTrue(r_rich["valid_container"])
        self.assertEqual(len(r_rich["track_timestamps"]), 2)
        self.assertIn("HandBrake 1", r_rich["encoder_tags"])
        self.assertIn("CapCut 4.0", r_rich["encoder_tags"])

        # Masked airlock hides custom brands, custom top box, and tkhd timestamps
        r_red = apply_media_redaction(r_rich, redact=True)
        self.assertEqual(r_red["ftyp"]["major_brand"], "[REDACTED_BRAND]")
        self.assertIn("[REDACTED_BRAND]", r_red["ftyp"]["compatible_brands"])
        self.assertIn("[REDACTED_FOURCC]", r_red["top_level_boxes"])
        self.assertEqual(r_red["track_timestamps"][0]["creation_time_utc"], "[REDACTED_MEDIA_TIMESTAMP]")

        # Timesketch JSONL exports both mvhd and tkhd track timestamps!
        ts_rich = build_timesketch_events(r_rich, redact=False)
        self.assertGreaterEqual(len([e for e in ts_rich if e["data_type"] == "starshield:media:tkhd_created"]), 2)

        # Truncated mvhd/tkhd/ftyp/largesize fail cleanly
        self.assertFalse(inspect_media_container(_box(b"ftyp", b"iso"))["valid_container"])
        self.assertFalse(inspect_media_container(ftyp_custom + _box(b"moov", _box(b"mvhd", b"\x01\x00\x00\x00\x00")))["valid_container"])
        self.assertFalse(inspect_media_container(ftyp_custom + _box(b"moov", _box(b"tkhd", b"\x09\x00\x00\x00")))["valid_container"])

    def test_09_atomic_output_overwrite_and_unredacted_cli_exports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f_ev = root / "sample.txt"
            f_ev.write_bytes(b"overwrite-and-export-test")
            seal_p = root / "seal.json"

            # Initial seal + explicit --allow-overwrite succeeds
            rc1, _, _ = _run_cli(["seal", str(f_ev), "--output", str(seal_p)])
            self.assertEqual(rc1, 0)
            rc2, _, _ = _run_cli(["--unredacted", "seal", str(f_ev), "--output", str(seal_p), "--allow-overwrite"])
            self.assertEqual(rc2, 0)

            # Symlink & multi-hardlink --output strictly refused even with --allow-overwrite
            sym_out = root / "sym_out.json"
            sym_out.symlink_to(seal_p)
            self.assertEqual(_run_cli(["seal", str(f_ev), "--output", str(sym_out), "--allow-overwrite"])[0], 2)

            hl_out = root / "hl_out.json"
            os.link(seal_p, hl_out)
            self.assertEqual(_run_cli(["seal", str(f_ev), "--output", str(hl_out), "--allow-overwrite"])[0], 2)
            hl_out.unlink()

            # Unredacted CLI export-case & export-timesketch emit full mtime/hash metadata cleanly
            rc_c, out_c, _ = _run_cli(["--unredacted", "export-case", str(seal_p)])
            rc_t, out_t, _ = _run_cli(["--unredacted", "export-timesketch", str(seal_p)])
            self.assertEqual(rc_c, 0)
            self.assertEqual(rc_t, 0)
            self.assertIn("sample.txt", out_c)
            self.assertIn("starshield:evidence:file_mtime", out_t)


if __name__ == "__main__":
    unittest.main()
