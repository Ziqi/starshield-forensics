#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 Ziqi Xiao
# SPDX-License-Identifier: MIT
"""
Clean-Room Regression & Adversarial Test Suite for StarShield v0.6.0:
  1. Velociraptor Offline Collection ZIP 4-Gate Completeness Reconciler, Cross-Platform
     Percent-Encoded Path Decoder (`C%3A`, `%5C%5C.%5CC%3A`, `results/*%2F*.json`, `%2Econfig`),
     `SIGINT` Silent-Drop Detection, In-Memory Deep Sub-Engine Chaining, `Chrome.LocalStorage` /
     `Chrome.SessionStorage` Check-Digit IOC Binding, and `CASE`/`Timesketch` Warning Propagation.
  2. Deep ISO 32000-1 PDF Incremental Revision, `Type-2 /ObjStm`, `/Type /XRef` PNG Predictor,
     PAdES `/FT /Sig` `/AP` Exemption, and `/ToUnicode` CMap / `/Widths` Font Forensics.
  3. 11-Tool Offline `stdio` MCP Airlock and Release Metadata Parity.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from starshield import __version__  # noqa: E402
from starshield._pdf_deep import (  # noqa: E402
    _apply_pdf_predictor,
    _dict_int,
    _parse_tounicode_cmap,
)
from starshield.cli import (  # noqa: E402
    build_synthetic_leveldb_sstable_bytes,
    build_synthetic_leveldb_wal_bytes,
    main as cli_main,
)
from starshield.evidence_seal import (  # noqa: E402
    SafeDiagnosticError,
    build_synthetic_rfc3161_response,
    verify_evidence_seal,
)
from starshield.exporters import (  # noqa: E402
    build_timesketch_events,
    export_case_uco_jsonld,
    export_timesketch_jsonl,
)
from starshield.image_containers import build_valid_png_with_iccp  # noqa: E402
from starshield.mcp_server import MCP_TOOLS, handle_mcp_message  # noqa: E402
from starshield.media_containers import build_valid_mp4_with_mvhd_and_xmp  # noqa: E402
from starshield.pdf_containers import apply_pdf_redaction, inspect_pdf_container  # noqa: E402
from starshield.velo_ingest import (  # noqa: E402
    apply_velo_ingest_redaction,
    ingest_velociraptor_zip,
    ingest_velociraptor_zip_bytes,
)


def _assemble_pdf(
    objects: list[tuple[int, bytes]],
    root_ref: int,
    extra_trailer: bytes = b"",
) -> tuple[bytes, dict[str | int, int]]:
    """Build a valid single-revision classic-xref PDF from (obj_num, body) tuples."""
    buf = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    max_obj = 0
    for onum, body in objects:
        offsets[onum] = len(buf)
        max_obj = max(max_obj, onum)
        buf.extend(f"{onum} 0 obj\n".encode("ascii"))
        buf.extend(body)
        if not body.endswith(b"\n"):
            buf.extend(b"\n")
        buf.extend(b"endobj\n")
    xref_off = len(buf)
    buf.extend(f"xref\n0 {max_obj + 1}\n0000000000 65535 f \n".encode("ascii"))
    for i in range(1, max_obj + 1):
        if i in offsets:
            buf.extend(f"{offsets[i]:010d} 00000 n \n".encode("ascii"))
        else:
            buf.extend(b"0000000000 65535 f \n")
    buf.extend(
        f"trailer\n<< /Size {max_obj + 1} /Root {root_ref} 0 R {extra_trailer.decode('latin-1')} >>\n"
        f"startxref\n{xref_off}\n%%EOF\n".encode("latin-1")
    )
    return bytes(buf), {"xref_off": xref_off, "max_obj": max_obj, **offsets}


def _append_pdf_revision(
    base_pdf: bytes,
    prev_xref: int,
    new_objects: list[tuple[int, bytes]],
    root_ref: int,
    new_size: int,
    extra_trailer: bytes = b"",
) -> tuple[bytes, int]:
    """Append an ISO 32000-1 incremental update revision to base_pdf."""
    buf = bytearray(base_pdf)
    offsets: list[tuple[int, int]] = []
    for onum, body in new_objects:
        offsets.append((onum, len(buf)))
        buf.extend(f"{onum} 0 obj\n".encode("ascii"))
        buf.extend(body)
        if not body.endswith(b"\n"):
            buf.extend(b"\n")
        buf.extend(b"endobj\n")
    xref_off = len(buf)
    buf.extend(b"xref\n")
    for onum, off in sorted(offsets):
        buf.extend(f"{onum} 1\n{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {new_size} /Prev {prev_xref} /Root {root_ref} 0 R {extra_trailer.decode('latin-1')} >>\n"
        f"startxref\n{xref_off}\n%%EOF\n".encode("latin-1")
    )
    return bytes(buf), xref_off


class TestV060PdfDeepForensics(unittest.TestCase):
    def test_01_benign_signed_and_linearized_pdfs_have_zero_false_positives(self) -> None:
        content_stream = b"<< /Length 30 >>\nstream\nBT /F1 12 Tf (GBP 18400) Tj ET\nendstream"
        base_objs = [
            (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
            (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"),
            (4, content_stream),
            (5, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"),
        ]
        base_pdf, meta = _assemble_pdf(base_objs, root_ref=1)
        sig_objs = [
            (1, b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] /SigFlags 3 >> >>"),
            (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Annots [6 0 R] /Resources << /Font << /F1 5 0 R >> >> >>"),
            (6, b"<< /Type /Annot /Subtype /Widget /FT /Sig /V 7 0 R /Rect [0 0 0 0] >>"),
            (7, b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange [0 100 200 300] /Contents <0000> >>"),
        ]
        signed_pdf, _ = _append_pdf_revision(base_pdf, meta["xref_off"], sig_objs, root_ref=1, new_size=8)
        rep_sig = inspect_pdf_container(signed_pdf, "bank_signed.pdf")
        self.assertEqual(rep_sig["revision_classification"], "SIGNATURE_ADDITION")
        self.assertFalse(rep_sig["high_risk_content_tampering"])
        self.assertFalse(rep_sig["font_forensics"]["has_font_tampering_signal"])

        lin_base, lin_meta = _assemble_pdf(
            [(1, b"<< /Linearized 1 /L 1000 /O 3 /E 500 /N 1 /T 800 >>")],
            root_ref=2,
        )
        lin_pdf, _ = _append_pdf_revision(
            lin_base,
            lin_meta["xref_off"],
            [
                (2, b"<< /Type /Catalog /Pages 3 0 R >>"),
                (3, b"<< /Type /Pages /Kids [4 0 R] /Count 1 >>"),
                (4, b"<< /Type /Page /Parent 3 0 R /Contents 5 0 R >>"),
                (5, content_stream),
            ],
            root_ref=2,
            new_size=6,
        )
        rep_lin = inspect_pdf_container(lin_pdf, "bank_linearized.pdf")
        self.assertTrue(rep_lin["is_linearized"])
        self.assertEqual(rep_lin["revision_classification"], "LINEARIZATION_ONLY")
        self.assertFalse(rep_lin["high_risk_content_tampering"])

    def test_02_incremental_content_mutation_and_font_subset_injection_detected(self) -> None:
        single_multi_sub, _ = _assemble_pdf(
            [
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> >>"),
                (4, b"<< /Length 22 >>\nstream\nBT /F1 12 Tf (OK) Tj ET\nendstream"),
                (5, b"<< /Type /Font /Subtype /TrueType /BaseFont /AAAAAA+Inter >>"),
                (6, b"<< /Type /Font /Subtype /TrueType /BaseFont /BBBBBB+Inter-Bold >>"),
            ],
            root_ref=1,
        )
        rep_clean = inspect_pdf_container(single_multi_sub, "chrome_normal.pdf")
        self.assertFalse(rep_clean["high_risk_content_tampering"])
        self.assertFalse(rep_clean["font_forensics"]["has_font_tampering_signal"])

        base_pdf, meta = _assemble_pdf(
            [
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"),
                (4, b"<< /Length 30 >>\nstream\nBT /F1 12 Tf (GBP 18400) Tj ET\nendstream"),
                (5, b"<< /Type /Font /Subtype /TrueType /BaseFont /AAAAAA+BankSans >>"),
            ],
            root_ref=1,
        )
        tampered_pdf, _ = _append_pdf_revision(
            base_pdf,
            meta["xref_off"],
            [
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 6 0 R /Resources << /Font << /F1 5 0 R /F2 7 0 R >> >> >>"),
                (6, b"<< /Length 30 >>\nstream\nBT /F1 12 Tf (GBP 98400) Tj ET\nendstream"),
                (7, b"<< /Type /Font /Subtype /TrueType /BaseFont /ZZZZZZ+FakeEditorSans >>"),
            ],
            root_ref=1,
            new_size=8,
        )
        rep_tamper = inspect_pdf_container(tampered_pdf, "tampered_invoice.pdf")
        self.assertEqual(rep_tamper["revision_classification"], "CONTENT_STREAM_OR_GLYPH_MUTATION")
        self.assertTrue(rep_tamper["high_risk_content_tampering"])
        self.assertTrue(rep_tamper["font_forensics"]["has_font_tampering_signal"])
        self.assertIn("ZZZZZZ+FakeEditorSans", rep_tamper["font_forensics"]["incremental_injected_subsets"])

        snap = copy.deepcopy(rep_tamper)
        red = apply_pdf_redaction(rep_tamper, redact=True)
        self.assertEqual(rep_tamper, snap)
        self.assertNotIn("ZZZZZZ+FakeEditorSans", json.dumps(red))
        self.assertIsNone(red["revision_analysis"][0]["xref_offset"])

    def test_03_objstm_type2_xref_png_predictor_tounicode_widths_and_encryption(self) -> None:
        fake_aes_cipher = b"\xde\xad\xbe\xef\x12\x34\x56\x78" * 8
        enc_pdf, _ = _assemble_pdf(
            [
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"),
                (4, f"<< /Filter /FlateDecode /Length {len(fake_aes_cipher)} >>\nstream\n".encode() + fake_aes_cipher + b"\nendstream"),
                (5, b"<< /Filter /Standard /V 4 /R 4 /CF << /StdCF << /CFM /AESV2 >> >> >>"),
            ],
            root_ref=1,
            extra_trailer=b"/Encrypt 5 0 R",
        )
        rep_enc = inspect_pdf_container(enc_pdf, "bank_aes_protected.pdf")
        self.assertEqual(rep_enc["encryption_status"], "ENCRYPTED_UNSUPPORTED")
        self.assertTrue(rep_enc["is_encrypted"])
        self.assertTrue(rep_enc["valid_container"])
        self.assertFalse(rep_enc["high_risk_content_tampering"])
        self.assertEqual(rep_enc["container_errors"], [])

        spoof_cmap = (
            b"/CIDInit /ProcSet findresource begin\n"
            b"1 beginbfchar\n<31> <0039>\nendbfchar\nend\n"
        )
        cmap_comp = zlib.compress(spoof_cmap)
        spoof_pdf, _ = _assemble_pdf(
            [
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"),
                (4, b"<< /Length 26 >>\nstream\nBT /F1 12 Tf (18400) Tj ET\nendstream"),
                (5, b"<< /Type /Font /Subtype /TrueType /BaseFont /MeridianMono /FirstChar 48 /LastChar 57 /Widths [500 500] /ToUnicode 6 0 R >>"),
                (6, f"<< /Filter /FlateDecode /Length {len(cmap_comp)} >>\nstream\n".encode() + cmap_comp + b"\nendstream"),
            ],
            root_ref=1,
        )
        rep_spoof = inspect_pdf_container(spoof_pdf, "cmap_spoof.pdf")
        signals = {a["signal"] for a in rep_spoof["font_forensics"]["anomalies"]}
        self.assertIn("TOUNICODE_CMAP_CONFLICT", signals)
        self.assertIn("GLYPH_OUTSIDE_WIDTHS_RANGE", signals)

        buf = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
        obj1_body = b"<< /Type /Catalog /Pages 2 0 R >>"
        obj2_body = b"<< /Type /Pages /Kids [] /Count 0 >>"
        hdr_tbl = f"1 0 2 {len(obj1_body) + 1} ".encode("ascii")
        objstm_plain = hdr_tbl + obj1_body + b" " + obj2_body
        objstm_comp = zlib.compress(objstm_plain)
        obj10_off = len(buf)
        buf.extend(
            f"10 0 obj\n<< /Type /ObjStm /N 2 /First {len(hdr_tbl)} /Filter /FlateDecode /Length {len(objstm_comp)} >>\nstream\n".encode("ascii")
            + objstm_comp
            + b"\nendstream\nendobj\n"
        )
        xref_off = len(buf)
        raw_rows = [
            bytes([0, 0, 0, 0, 255]),
            bytes([2, 0, 0, 10, 0]),
            bytes([2, 0, 0, 10, 1]),
            bytes([1]) + obj10_off.to_bytes(3, "big") + bytes([0]),
            bytes([1]) + xref_off.to_bytes(3, "big") + bytes([0]),
        ]
        pred_buf = bytearray()
        prev_row = bytes(5)
        for row in raw_rows:
            pred_buf.append(2)
            for b_cur, b_prev in zip(row, prev_row, strict=True):
                pred_buf.append((b_cur - b_prev) & 0xFF)
            prev_row = row
        xref_comp = zlib.compress(bytes(pred_buf))
        buf.extend(
            f"11 0 obj\n<< /Type /XRef /Size 12 /Index [0 3 10 2] /W [1 3 1] /Root 1 0 R "
            f"/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 5 >> "
            f"/Length {len(xref_comp)} >>\nstream\n".encode("ascii")
            + xref_comp
            + b"\nendstream\nendobj\n"
            + f"startxref\n{xref_off}\n%%EOF\n".encode("ascii")
        )
        rep_objstm = inspect_pdf_container(bytes(buf), "objstm_predictor.pdf")
        self.assertEqual(rep_objstm["objstm_analysis"]["type2_xref_entries"], 2)
        self.assertGreaterEqual(rep_objstm["objstm_analysis"]["objects_resolved_via_xref"], 2)
        self.assertEqual(rep_objstm["objstm_analysis"]["errors"], [])

    def test_04_pades_ap_widths_isolation_predictor_and_indirect_resource_edges(self) -> None:
        # Visible PAdES signature /AP exemption + overlapping linearized XRef
        content_stream = b"<< /Length 30 >>\nstream\nBT /F1 12 Tf (GBP 18400) Tj ET\nendstream"
        base_pdf, meta = _assemble_pdf(
            [
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"),
                (4, content_stream),
                (5, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"),
            ],
            root_ref=1,
        )
        ap_stream = b"<< /Type /XObject /Subtype /Form /BBox [0 0 120 40] /Resources << /Font << /SigF1 9 0 R >> >> /Length 28 >>\nstream\nBT /SigF1 10 Tf (Signed) Tj ET\nendstream"
        signed_pdf, _ = _append_pdf_revision(
            base_pdf,
            meta["xref_off"],
            [
                (1, b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] /SigFlags 3 >> >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Annots [6 0 R] /Resources << /Font << /F1 5 0 R >> >> >>"),
                (6, b"<< /Type /Annot /Subtype /Widget /FT /Sig /V 7 0 R /AP << /N 8 0 R >> /Rect [10 10 130 50] >>"),
                (7, b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange [0 100 200 300] /Contents <0000> >>"),
                (8, ap_stream),
                (9, b"<< /Type /Font /Subtype /TrueType /BaseFont /SIGFNT+Helvetica >>"),
            ],
            root_ref=1,
            new_size=10,
        )
        rep_sig = inspect_pdf_container(signed_pdf, "visible_pades.pdf")
        self.assertEqual(rep_sig["revision_classification"], "SIGNATURE_ADDITION")
        self.assertFalse(rep_sig["high_risk_content_tampering"])

        # Per-font /Widths isolation + indirect /Length & null /DecodeParms + bfrange array
        self.assertIsNone(_dict_int(b"<< /Length 9 0 R /Filter /FlateDecode >>", b"/Length"))
        self.assertEqual(_dict_int(b"<< /Length 42 /Filter /FlateDecode >>", b"/Length"), 42)
        self.assertIsNone(_apply_pdf_predictor(b"\x02\x01\x02\x03\x04\x05\x99", predictor=12, columns=5))
        parsed_cmap = _parse_tounicode_cmap(
            b"/CIDInit /ProcSet findresource begin\n1 beginbfrange\n<0031> <0032> [<0039> <0038>]\nendbfrange\nend\n"
        )
        self.assertEqual(parsed_cmap[0x31], "9")
        self.assertEqual(parsed_cmap[0x32], "8")

        # Negative relative offset in /ObjStm rejected
        nbuf = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
        hdr = b"1 -10 "
        comp = zlib.compress(hdr + b"<< /Type /Catalog >>")
        o10 = len(nbuf)
        nbuf.extend(
            f"10 0 obj\n<< /Type /ObjStm /N 1 /First {len(hdr)} /Filter /FlateDecode /Length {len(comp)} >>\nstream\n".encode("ascii")
            + comp
            + b"\nendstream\nendobj\n"
        )
        xoff = len(nbuf)
        xcomp = zlib.compress(
            bytes([0, 0, 0, 0, 255])
            + bytes([2, 0, 0, 10, 0])
            + bytes([1]) + o10.to_bytes(3, "big") + bytes([0])
            + bytes([1]) + xoff.to_bytes(3, "big") + bytes([0])
        )
        nbuf.extend(
            f"11 0 obj\n<< /Type /XRef /Size 12 /Index [0 2 10 2] /W [1 3 1] /Root 1 0 R /Filter /FlateDecode /Length {len(xcomp)} >>\nstream\n".encode("ascii")
            + xcomp
            + b"\nendstream\nendobj\nstartxref\n"
            + f"{xoff}\n%%EOF\n".encode("ascii")
        )
        rep_neg = inspect_pdf_container(bytes(nbuf), "neg_objstm.pdf")
        self.assertEqual(rep_neg["objstm_analysis"]["objects_resolved_via_xref"], 0)

        # Indirect /Resources & /XObject subdict mutation + XObject omitting optional /Type /XObject
        img_v1 = b"<< /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceGray /Length 1 >>\nstream\n\x00\nendstream"
        img_v2 = b"<< /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceGray /Length 1 >>\nstream\n\xff\nendstream"
        b_ind, m_ind = _assemble_pdf(
            [
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources 10 0 R >>"),
                (4, b"<< /Length 28 >>\nstream\nq 100 0 0 100 0 0 cm /Im1 Do Q\nendstream"),
                (5, img_v1),
                (6, img_v2),
                (10, b"<< /XObject 11 0 R >>"),
                (11, b"<< /Im1 5 0 R >>"),
            ],
            root_ref=1,
        )
        mut_sub, _ = _append_pdf_revision(b_ind, m_ind["xref_off"], [(11, b"<< /Im1 6 0 R >>")], root_ref=1, new_size=12)
        rep_sub = inspect_pdf_container(mut_sub, "subdict_swap.pdf")
        self.assertEqual(rep_sub["revision_classification"], "CONTENT_STREAM_OR_GLYPH_MUTATION")
        self.assertTrue(rep_sub["high_risk_content_tampering"])

        mut_notype, _ = _append_pdf_revision(b_ind, m_ind["xref_off"], [(5, img_v2)], root_ref=1, new_size=12)
        rep_notype = inspect_pdf_container(mut_notype, "notype_img.pdf")
        self.assertEqual(rep_notype["revision_classification"], "CONTENT_STREAM_OR_GLYPH_MUTATION")
        self.assertTrue(rep_notype["high_risk_content_tampering"])


class TestV060VelociraptorClosedLoopAndGates(unittest.TestCase):
    def _build_tampered_invoice_pdf(self) -> bytes:
        spoof_cmap = b"/CIDInit /ProcSet findresource begin\n1 beginbfchar\n<31> <0039>\nendbfchar\nend\n"
        cmap_comp = zlib.compress(spoof_cmap)
        base_pdf, meta = _assemble_pdf(
            [
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"),
                (4, b"<< /Length 30 >>\nstream\nBT /F1 12 Tf (GBP 18400) Tj ET\nendstream"),
                (5, b"<< /Type /Font /Subtype /TrueType /BaseFont /AAAAAA+BankSans /ToUnicode 6 0 R >>"),
                (6, f"<< /Filter /FlateDecode /Length {len(cmap_comp)} >>\nstream\n".encode("ascii") + cmap_comp + b"\nendstream"),
            ],
            root_ref=1,
        )
        tampered, _ = _append_pdf_revision(
            base_pdf,
            meta["xref_off"],
            [
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 7 0 R /Resources << /Font << /F1 5 0 R /F2 8 0 R >> >> >>"),
                (7, b"<< /Length 30 >>\nstream\nBT /F1 12 Tf (GBP 98400) Tj ET\nendstream"),
                (8, b"<< /Type /Font /Subtype /TrueType /BaseFont /ZZZZZZ+EditedFont >>"),
            ],
            root_ref=1,
            new_size=9,
        )
        return tampered

    def _build_complete_crossplatform_velo_zip(self, *, omit_manifest: bool = False) -> bytes:
        pdf_bytes = self._build_tampered_invoice_pdf()
        png_bytes = build_valid_png_with_iccp("Display P3", "APPL")
        mp4_bytes = build_valid_mp4_with_mvhd_and_xmp("Lavf60.16.100")
        sst_bytes = build_synthetic_leveldb_sstable_bytes()
        wal_bytes = build_synthetic_leveldb_wal_bytes()
        cur_bytes = b"MANIFEST-000001\n"
        man_bytes = b""

        upload_specs: list[tuple[str, bytes]] = [
            ("uploads/auto/C%3A/Users/alice/Documents/INV-2026.pdf", pdf_bytes),
            ("uploads/ntfs/%5C%5C.%5CC%3A/Users/alice/Pictures/receipt.png", png_bytes),
            ("uploads/auto/C%3A/Users/alice/Videos/clip.mp4", mp4_bytes),
            ("uploads/file/home/alice/%2Econfig/google-chrome/Default/Local Storage/leveldb/CURRENT", cur_bytes),
            ("uploads/file/home/alice/%2Econfig/google-chrome/Default/Local Storage/leveldb/000005.ldb", sst_bytes),
            ("uploads/file/home/alice/%2Econfig/google-chrome/Default/Local Storage/leveldb/000003.log", wal_bytes),
        ]
        if not omit_manifest:
            upload_specs.append(
                ("uploads/file/home/alice/%2Econfig/google-chrome/Default/Local Storage/leveldb/MANIFEST-000001", man_bytes)
            )

        total_bytes = sum(len(b) for _, b in upload_specs)
        uploads_manifest_lines = [
            json.dumps(
                {
                    "filename": zp,
                    "file_size": len(blob),
                    "uploaded_size": len(blob),
                    "sha256": hashlib.sha256(blob).hexdigest(),
                }
            )
            for zp, blob in upload_specs
        ]
        all_matches_lines = [
            json.dumps({"OSPath": "C:\\Users\\alice\\Documents", "IsDir": True, "Mode": "drwxr-xr-x"}),
        ] + [
            json.dumps({"OSPath": zp, "IsDir": False, "Mode": "-rw-r--r--", "Size": len(blob)})
            for zp, blob in upload_specs
        ]

        local_storage_rows = [
            json.dumps(
                {
                    "OSPath": "/home/alice/.config/google-chrome/Default/Local Storage/leveldb/000005.ldb",
                    "Origin": "https://portal.meridian-logistics.example",
                    "StorageKey": "https://portal.meridian-logistics.example/",
                    "Key": "draft_beneficiary_iban",
                    "Value": "Settlement GBP 18,400.00 to IBAN GB82WEST12345698765432 ref RF18539007547034",
                    "Sequence": 2005,
                    "Status": "Deleted",
                    "Type": "Value",
                    "Source": "SSTable",
                }
            ),
            json.dumps(
                {
                    "OSPath": "/home/alice/.config/google-chrome/Default/Session Storage/000003.log",
                    "Origin": "https://portal.meridian-logistics.example",
                    "TabId": 42,
                    "Key": "active_wire_swift",
                    "Value": "Wire SWIFT code: NWBKGB2LXXX",
                    "Sequence": 2010,
                    "Status": "Live",
                    "Type": "Value",
                    "Source": "WAL",
                }
            ),
        ]

        ctx = {
            "state": 2,
            "total_uploaded_files": len(upload_specs),
            "total_uploaded_bytes": total_bytes,
            "total_expected_uploaded_bytes": total_bytes,
            "request": {
                "artifacts": [
                    "Windows.KapeFiles.Targets",
                    "Linux.Applications.Chrome.LocalStorage",
                ]
            },
            "artifacts_with_results": [
                "Windows.KapeFiles.Targets/All Matches Metadata",
                "Windows.KapeFiles.Targets/Uploads",
                "Linux.Applications.Chrome.LocalStorage",
            ],
        }

        bio = io.BytesIO()
        with zipfile.ZipFile(bio, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("collection_context.json", json.dumps(ctx, indent=2))
            zf.writestr("log.json", json.dumps({"level": "INFO", "msg": "Collection completed cleanly"}) + "\n")
            zf.writestr("uploads.json", "\n".join(uploads_manifest_lines) + "\n")
            zf.writestr(
                "results/Windows.KapeFiles.Targets%2FAll Matches Metadata.json",
                "\n".join(all_matches_lines) + "\n",
            )
            zf.writestr(
                "results/Windows.KapeFiles.Targets%2FUploads.json",
                "\n".join(uploads_manifest_lines) + "\n",
            )
            zf.writestr(
                "results/Linux.Applications.Chrome.LocalStorage.json",
                "\n".join(local_storage_rows) + "\n",
            )
            for zp, blob in upload_specs:
                zf.writestr(zp, blob)
        return bio.getvalue()

    def test_05_crossplatform_paths_complete_audit_deep_chaining_and_rfc3161(self) -> None:
        zip_bytes = self._build_complete_crossplatform_velo_zip(omit_manifest=False)
        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "Collection-CROSSPLATFORM.zip"
            zpath.write_bytes(zip_bytes)
            before_files = sorted(p.name for p in Path(td).iterdir())

            rep = ingest_velociraptor_zip(zpath)
            after_files = sorted(p.name for p in Path(td).iterdir())
            self.assertEqual(before_files, after_files)
            self.assertTrue(rep["read_only_invariance"]["verified"])
            self.assertEqual(rep["collection_completeness"], "COMPLETE_COLLECTION")
            self.assertEqual(rep["collection_completeness_audit"]["anomaly_count"], 0)
            self.assertEqual(rep["collection_completeness_audit"]["metadata_degraded_warnings"], [])
            self.assertEqual(rep["seal_envelope"]["collection_completeness"], "COMPLETE_COLLECTION")

            # Verify decoded virtual paths preserved alongside raw_zip_path
            art_by_dec = {a["decoded_virtual_path"]: a for a in rep["parsed_artifacts"]}
            self.assertIn("results/Windows.KapeFiles.Targets/All Matches Metadata.json", art_by_dec)
            self.assertEqual(
                art_by_dec["results/Windows.KapeFiles.Targets/All Matches Metadata.json"]["rel_path"],
                "results/Windows.KapeFiles.Targets%2FAll Matches Metadata.json",
            )

            # Verify all 5 deep sub-engine inspections fired in memory
            insp_by_dec = {d["decoded_virtual_path"]: d for d in rep["deep_upload_inspections"]}
            self.assertIn("uploads/auto/C:/Users/alice/Documents/INV-2026.pdf", insp_by_dec)
            pdf_insp = insp_by_dec["uploads/auto/C:/Users/alice/Documents/INV-2026.pdf"]
            self.assertEqual(pdf_insp["summary"]["revision_classification"], "CONTENT_STREAM_OR_GLYPH_MUTATION")
            self.assertTrue(pdf_insp["summary"]["high_risk_content_tampering"])
            self.assertIn("TOUNICODE_CMAP_CONFLICT", pdf_insp["summary"]["font_anomaly_signals"])

            self.assertIn("uploads/ntfs/C:/Users/alice/Pictures/receipt.png", insp_by_dec)
            self.assertTrue(insp_by_dec["uploads/ntfs/C:/Users/alice/Pictures/receipt.png"]["summary"]["valid_container"])
            self.assertIn("uploads/auto/C:/Users/alice/Videos/clip.mp4", insp_by_dec)
            self.assertEqual(
                insp_by_dec["uploads/auto/C:/Users/alice/Videos/clip.mp4"]["summary"]["format"], "MP4"
            )
            ldb_path = "uploads/file/home/alice/.config/google-chrome/Default/Local Storage/leveldb/000005.ldb"
            wal_path = "uploads/file/home/alice/.config/google-chrome/Default/Local Storage/leveldb/000003.log"
            self.assertIn(ldb_path, insp_by_dec)
            self.assertTrue(insp_by_dec[ldb_path]["crc32c_summary"]["valid_sstable_footer"])
            self.assertGreaterEqual(insp_by_dec[ldb_path]["crc32c_summary"]["data_blocks_verified"], 1)
            self.assertEqual(insp_by_dec[ldb_path]["crc32c_summary"]["corrupted_blocks_count"], 0)
            self.assertGreaterEqual(insp_by_dec[ldb_path]["crc32c_summary"]["tombstone_entries_seen"], 1)
            self.assertIn(wal_path, insp_by_dec)
            self.assertGreaterEqual(insp_by_dec[wal_path]["crc32c_summary"]["valid_physical_frames"], 1)
            self.assertEqual(insp_by_dec[wal_path]["crc32c_summary"]["corrupted_frames_count"], 0)

            # Verify Chrome.LocalStorage / SessionStorage IOC bindings (Origin, Key, TabId, Live vs Deleted)
            self.assertEqual(rep["validated_ioc_finding_count"], 2)
            f0, f1 = rep["validated_ioc_findings"]
            self.assertEqual(f0["status"], "Deleted")
            self.assertEqual(f0["origin"], "https://portal.meridian-logistics.example")
            self.assertEqual(f0["key"], "draft_beneficiary_iban")
            self.assertIn("GB82WEST12345698765432", f0["validated_iocs"]["mod97_validated_ibans"])
            self.assertIn("RF18539007547034", f0["validated_iocs"]["iso11649_creditor_references"])
            self.assertIn("GBP 18,400.00", f0["extracted_currency_amounts"])

            self.assertEqual(f1["status"], "Live")
            self.assertEqual(f1["tab_id"], 42)
            self.assertIn("NWBKGB2LXXX", f1["validated_iocs"]["validated_swift_bics"])

            # Verify verify_evidence_seal accepts the Velociraptor seal_envelope with %3A / %5C / %2E raw paths!
            seal_ver = verify_evidence_seal(rep["seal_envelope"])
            self.assertTrue(seal_ver["verified"], f"Seal verification failed: {seal_ver['issues']}")

            # Verify RFC 3161 .tsr upgrade & mismatched .tsr rejection
            env_sha = rep["seal_envelope"]["envelope_sha256"]
            tsr_bytes = build_synthetic_rfc3161_response(env_sha, nonce=777777)
            tsr_path = Path(td) / "velo.tsr"
            tsr_path.write_bytes(tsr_bytes)
            rep_ts = ingest_velociraptor_zip(zpath, tsr_path=tsr_path)
            self.assertEqual(rep_ts["seal_status"], "TIMESTAMPED_RFC3161")
            with self.assertRaises(SafeDiagnosticError):
                ingest_velociraptor_zip_bytes(zip_bytes, tsr_bytes=build_synthetic_rfc3161_response("0" * 64, nonce=1))

            # Verify default zero-PII redaction masks every sensitive string without mutating original
            snap = copy.deepcopy(rep)
            red = apply_velo_ingest_redaction(rep, redact=True)
            self.assertEqual(rep, snap)
            red_json = json.dumps(red)
            for secret in (
                "GB82WEST12345698765432",
                "NWBKGB2LXXX",
                "meridian-logistics.example",
                "draft_beneficiary_iban",
                "INV-2026.pdf",
                "ZZZZZZ+EditedFont",
                "/home/alice",
            ):
                self.assertNotIn(secret, red_json)

        # Gate 4 metadata degradation when MANIFEST-* is missing but CURRENT + .ldb/.log exist
        degraded_zip = self._build_complete_crossplatform_velo_zip(omit_manifest=True)
        rep_deg = ingest_velociraptor_zip_bytes(degraded_zip)
        self.assertEqual(rep_deg["collection_completeness"], "COMPLETE_COLLECTION")
        deg_warns = rep_deg["collection_completeness_audit"]["metadata_degraded_warnings"]
        self.assertEqual(len(deg_warns), 1)
        self.assertEqual(deg_warns[0]["code"], "LEVELDB_MANIFEST_MISSING_METADATA_DEGRADED")

    def test_06_all_four_anti_truncation_gates_and_case_timesketch_warning_propagation(self) -> None:
        # Gate 3 SIGINT silent-drop scenario: state == 2, All Matches Metadata has 5 non-dir files (+1 dir),
        # but SIGINT killed upload workers after 3 files (Uploads.json == 3, root uploads.json == 3)!
        blob = b"evidence_payload_bytes"
        b_sha = hashlib.sha256(blob).hexdigest()
        uploaded_3 = [
            f"uploads/auto/C%3A/Users/alice/doc_{i}.txt" for i in range(3)
        ]
        all_5_files = [
            f"uploads/auto/C%3A/Users/alice/doc_{i}.txt" for i in range(5)
        ]
        up_rows = [
            json.dumps({"filename": p, "file_size": len(blob), "uploaded_size": len(blob), "sha256": b_sha})
            for p in uploaded_3
        ]
        meta_rows = [json.dumps({"OSPath": "C:\\Users\\alice", "IsDir": True})] + [
            json.dumps({"OSPath": p, "IsDir": False, "Size": len(blob)}) for p in all_5_files
        ]
        sigint_ctx = {
            "state": 2,
            "total_uploaded_files": 3,
            "total_uploaded_bytes": 3 * len(blob),
            "total_expected_uploaded_bytes": 3 * len(blob),
            "request": {"artifacts": ["Windows.KapeFiles.Targets"]},
        }
        bio_sigint = io.BytesIO()
        with zipfile.ZipFile(bio_sigint, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("collection_context.json", json.dumps(sigint_ctx))
            zf.writestr("uploads.json", "\n".join(up_rows) + "\n")
            zf.writestr("results/Windows.KapeFiles.Targets%2FAll Matches Metadata.json", "\n".join(meta_rows) + "\n")
            zf.writestr("results/Windows.KapeFiles.Targets%2FUploads.json", "\n".join(up_rows) + "\n")
            for p in uploaded_3:
                zf.writestr(p, blob)

        rep_sigint = ingest_velociraptor_zip_bytes(bio_sigint.getvalue(), label="SIGINT_Collection.zip")
        self.assertEqual(rep_sigint["collection_completeness"], "PARTIAL_INTERRUPTED_COLLECTION")
        self.assertEqual(rep_sigint["seal_envelope"]["collection_completeness"], "PARTIAL_INTERRUPTED_COLLECTION")
        codes_g3 = {a["code"] for a in rep_sigint["collection_completeness_audit"]["anomalies"]}
        self.assertIn("SIGINT_OR_INFLIGHT_UPLOAD_ROW_MISMATCH", codes_g3)
        # Still seals existing 7 ZIP members deterministically!
        self.assertEqual(rep_sigint["seal_status"], "SEALED_LOCAL")
        self.assertTrue(verify_evidence_seal(rep_sigint["seal_envelope"])["verified"])

        # Export CASE JSON-LD & Timesketch JSONL from ingest-velo-zip report -> warning propagated!
        case_doc = export_case_uco_jsonld(rep_sigint, redact=True)
        action_nodes = [n for n in case_doc["@graph"] if n.get("@type") == "case-investigation:InvestigativeAction"]
        self.assertEqual(len(action_nodes), 1)
        self.assertIn("PARTIAL_INTERRUPTED_COLLECTION", action_nodes[0]["uco-core:description"])

        ts_events = build_timesketch_events(rep_sigint, redact=True)
        warn_evs = [e for e in ts_events if e.get("data_type") == "starshield:velociraptor:completeness_warning"]
        self.assertEqual(len(warn_evs), 1)
        self.assertIn("PARTIAL_INTERRUPTED_COLLECTION", warn_evs[0]["message"])
        jsonl_txt = export_timesketch_jsonl(rep_sigint, redact=True)
        self.assertIn("PARTIAL_INTERRUPTED_COLLECTION", jsonl_txt)

        # Gate 1 + Gate 2 + Gate 4 combined failures: state=1, log.json max_upload_bytes ERROR,
        # mid-file byte truncation (uploaded_size 10 < file_size 500), and LevelDB store missing CURRENT!
        bio_multi = io.BytesIO()
        with zipfile.ZipFile(bio_multi, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "collection_context.json",
                json.dumps(
                    {
                        "state": 1,
                        "total_uploaded_files": 2,
                        "total_uploaded_bytes": 10,
                        "total_expected_uploaded_bytes": 500,
                        "request": {"artifacts": ["Windows.Applications.Chrome.LocalStorage"]},
                    }
                ),
            )
            zf.writestr(
                "log.json",
                json.dumps({"level": "ERROR", "msg": "Hit max_upload_bytes truncation limit"}) + "\n",
            )
            zf.writestr(
                "uploads.json",
                json.dumps(
                    {
                        "filename": "uploads/auto/C%3A/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Local Storage/leveldb/000003.log",
                        "file_size": 500,
                        "uploaded_size": 10,
                    }
                )
                + "\n",
            )
            zf.writestr(
                "uploads/auto/C%3A/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Local Storage/leveldb/000003.log",
                b"0123456789",
            )
        rep_multi = ingest_velociraptor_zip_bytes(bio_multi.getvalue())
        self.assertEqual(rep_multi["collection_completeness"], "PARTIAL_INTERRUPTED_COLLECTION")
        m_codes = {a["code"] for a in rep_multi["collection_completeness_audit"]["anomalies"]}
        self.assertIn("INCOMPLETE_COLLECTION_STATE", m_codes)
        self.assertIn("EXPECTED_UPLOAD_BYTES_MISMATCH", m_codes)
        self.assertIn("COLLECTION_LOG_ERROR_OR_TRUNCATION", m_codes)
        self.assertIn("UPLOAD_COUNT_CONTEXT_MISMATCH", m_codes)
        self.assertIn("UPLOAD_MEMBER_BYTE_TRUNCATION", m_codes)
        self.assertIn("LEVELDB_STORE_CLOSURE_INCOMPLETE", m_codes)

    def test_07_velo_zip_blocks_traversals_symlinks_aes_zipbombs_and_corrupt_deflate(self) -> None:
        bad_paths = [
            "../escape.jsonl",
            "results/foo%2F..%2Fescape.json",
            "uploads/auto/C%3A/%2e%2e/%2e%2e/escape.txt",
            "uploads/auto/C%3A/%252e%252e/escape.txt",
            "uploads/auto/C%3A/bad%00null.txt",
            "C%3A/Windows/win.ini",
            "uploads/C%3A/Windows/win.ini",
            "uploads/auto/C%3A/Users/alice/file.txt%3AZone.Identifier",
        ]
        for bad_p in bad_paths:
            bio = io.BytesIO()
            with zipfile.ZipFile(bio, "w") as zf:
                zf.writestr(bad_p, "{}\n")
            with self.assertRaises(SafeDiagnosticError, msg=f"Failed to reject unsafe path: {bad_p!r}"):
                ingest_velociraptor_zip_bytes(bio.getvalue())

        # Symlink entry
        b_sym = io.BytesIO()
        with zipfile.ZipFile(b_sym, "w") as zf:
            zi = zipfile.ZipInfo("results/link.jsonl")
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, "/etc/passwd")
        with self.assertRaises(SafeDiagnosticError):
            ingest_velociraptor_zip_bytes(b_sym.getvalue())

        # Encrypted bit set
        b_enc = io.BytesIO()
        with zipfile.ZipFile(b_enc, "w") as zf:
            zf.writestr("results/secret.jsonl", "{}\n")
        raw_enc = bytearray(b_enc.getvalue())
        raw_enc[6] |= 0x01
        cd_pos = raw_enc.find(b"PK\x01\x02")
        raw_enc[cd_pos + 8] |= 0x01
        with self.assertRaises(SafeDiagnosticError):
            ingest_velociraptor_zip_bytes(bytes(raw_enc))

        # Zip-bomb cap
        b_bomb = io.BytesIO()
        with zipfile.ZipFile(b_bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("results/huge.jsonl", "A" * (2 * 1024 * 1024))
        with self.assertRaises(SafeDiagnosticError):
            ingest_velociraptor_zip_bytes(b_bomb.getvalue(), max_member_bytes=256 * 1024)

        # Corrupt deflate stream
        b_cor = io.BytesIO()
        with zipfile.ZipFile(b_cor, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("results/data.jsonl", '{"k":"v"}\n' * 100)
        raw_cor = bytearray(b_cor.getvalue())
        fname_len = struct.unpack_from("<H", raw_cor, 26)[0]
        extra_len = struct.unpack_from("<H", raw_cor, 28)[0]
        data_off = 30 + fname_len + extra_len
        for idx in range(data_off, min(data_off + 12, len(raw_cor))):
            raw_cor[idx] ^= 0xFF
        with self.assertRaises(SafeDiagnosticError):
            ingest_velociraptor_zip_bytes(bytes(raw_cor))

    def test_08_cli_and_11_tool_mcp_velo_ingest_export_and_detokenize(self) -> None:
        by_name = {t["name"]: t for t in MCP_TOOLS}
        self.assertEqual(len(by_name), 11)
        self.assertIn("starshield_ingest_velo_zip", by_name)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            zip_path = root / "velo_full.zip"
            zip_path.write_bytes(self._build_complete_crossplatform_velo_zip())
            out_rep = root / "velo_report.json"
            vault_p = root / "velo_vault.json"
            case_p = root / "velo_case.jsonld"
            ts_p = root / "velo_ts.jsonl"

            # CLI ingest-velo-zip with --pseudonymize --vault-file --output
            p_cli = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "starshield",
                    "--pseudonymize",
                    "--vault-file",
                    str(vault_p),
                    "ingest-velo-zip",
                    str(zip_path),
                    "--output",
                    str(out_rep),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=True,
            )
            masked_out = json.loads(p_cli.stdout)
            self.assertEqual(masked_out["collection_completeness"], "COMPLETE_COLLECTION")
            s_tag = masked_out["pseudonym_session_tag"]
            iban_tok = masked_out["validated_ioc_findings"][0]["validated_iocs"]["mod97_validated_ibans"][0]
            self.assertEqual(iban_tok, f"<IBAN_GB_{s_tag}_01>")
            self.assertNotIn("GB82WEST12345698765432", p_cli.stdout)

            # Local detokenize restores the IBAN cleanly
            p_det = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "starshield",
                    "detokenize",
                    "--vault",
                    str(vault_p),
                    "--text",
                    f"Hit: {iban_tok}",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("GB82WEST12345698765432", json.loads(p_det.stdout)["detokenized_text"])

            # CLI export-case & export-timesketch on --output report
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["export-case", str(out_rep), "--output", str(case_p)]), 0)
                self.assertEqual(cli_main(["export-timesketch", str(out_rep), "--output", str(ts_p)]), 0)
            self.assertTrue(case_p.is_file())
            ts_lines = [json.loads(ln) for ln in ts_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
            ts_types = {e["data_type"] for e in ts_lines}
            self.assertIn("starshield:evidence:seal", ts_types)
            self.assertIn("starshield:media:mvhd_created", ts_types)
            self.assertIn("starshield:leveldb:record", ts_types)

            # MCP starshield_ingest_velo_zip call
            m_resp = handle_mcp_message(
                {
                    "jsonrpc": "2.0",
                    "id": 201,
                    "method": "tools/call",
                    "params": {"name": "starshield_ingest_velo_zip", "arguments": {"zip_path": str(zip_path)}},
                },
                redact=True,
                max_mb=16,
                session_salt=b"S" * 32,
            )
            self.assertFalse(m_resp["result"]["isError"])
            m_body = m_resp["result"]["content"][0]["text"]
            self.assertNotIn("GB82WEST12345698765432", m_body)
            m_obj = json.loads(m_body)
            self.assertEqual(m_obj["velociraptor_ingest_report"]["collection_completeness"], "COMPLETE_COLLECTION")

    def test_09_release_version_and_workflow_parity(self) -> None:
        sec_text = (REPO_ROOT / "SECURITY-INSIGHTS.yml").read_text(encoding="utf-8")
        sbom_text = (REPO_ROOT / "scripts" / "generate_spdx_sbom.py").read_text(encoding="utf-8")
        self.assertIn(f"v{__version__}", sec_text)
        self.assertIn(f'RELEASE_VERSION = "{__version__}"', sbom_text)

        wf_dir = REPO_ROOT / ".github" / "workflows"
        if wf_dir.is_dir():
            ci_text = (wf_dir / "ci.yml").read_text(encoding="utf-8")
            pub_text = (wf_dir / "publish-pypi.yml").read_text(encoding="utf-8")
            att_text = (wf_dir / "attestations.yml").read_text(encoding="utf-8")
            self.assertIn(f"starshield_forensics-{__version__}-py3-none-any.whl", ci_text)
            self.assertIn(f"starshield_forensics-{__version__}.tar.gz", ci_text)
            self.assertIn("assert len(m['result']['tools']) == 11", ci_text)
            self.assertIn(f"v{__version__}", pub_text)
            self.assertIn(f"v{__version__}", att_text)


if __name__ == "__main__":
    unittest.main()
