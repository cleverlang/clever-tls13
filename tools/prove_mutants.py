#!/usr/bin/env python3
"""Negative checks for the laws: each mutant changes an expression of a live function in
src/ (a copy under out/mutants/), runs `clever prove` on that file, and must make at
least one of the named laws FAIL. A mutant every law survives means the laws do not pin
that piece of code down, and the run fails.

    python3 -I tools/prove_mutants.py            all mutants
    python3 -I tools/prove_mutants.py NAME ...   only these
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (name, file, original text, mutated text, laws expected to catch it)
MUTANTS = [
    ("nonce-byte-order", "record.clvr", "(8u64 *% (11u64 -% i))) & 255u64 }", "(8u64 *% (10u64 -% i))) & 255u64 }",
     ["nonce_unique_per_seq", "nonce_byte_position", "nonce_bytes_are_seq"]),
    ("seq-wraps", "record.clvr", "seq < SEQ_LAST -% 1u64", "seq < SEQ_LAST",
     ["seq_usable_advances", "seq_usable_exact"]),
    ("open-pack-shift", "record.clvr", "(n << 8) | ct", "(n << 7) | ct",
     ["open_pack_roundtrip", "open_pack_injective"]),
    ("sealed-no-type-byte", "record.clvr", "n +% 1u64 +% TAG_LEN", "n +% TAG_LEN",
     ["sealed_len_exact", "sealed_len_holds_tag", "sealed_len_bounds"]),
    ("record-limit-too-big", "conn.clvr", "{ MAX_PLAIN } else { MAX_CIPHER }", "{ MAX_PLAIN } else { MAX_CIPHER +% 256u64 }",
     ["accepted_record_fits_input", "record_limit_protected", "record_limit_bounded"]),
    ("verify-skips-cert", "handshake.clvr", "HT_CERTIFICATE_VERIFY && !hrr && p == P_C_WAIT_CV) { P_C_WAIT_FIN }",
     "HT_CERTIFICATE_VERIFY && !hrr && p == P_C_WAIT_CERT) { P_C_WAIT_FIN }",
     ["transition_requires_acceptance", "client_finished_after_verify", "accepted_has_successor"]),
    ("finished-skips-verify", "handshake.clvr", "HT_FINISHED && !hrr && p == P_C_WAIT_FIN) { P_CONNECTED }",
     "HT_FINISHED && !hrr && p == P_C_WAIT_CV) { P_CONNECTED }",
     ["connected_only_via_finished", "transition_requires_acceptance"]),
    ("second-hrr", "handshake.clvr", "hrr && p == P_C_WAIT_SH) { P_C_WAIT_SH2 }",
     "hrr && (p == P_C_WAIT_SH || p == P_C_WAIT_SH2)) { P_C_WAIT_SH2 }",
     ["client_hrr_once", "phase_monotonic", "no_handshake_self_loop"]),
    ("ee-as-server", "handshake.clvr", "{ t == HT_ENCRYPTED_EXTENSIONS && client }", "{ t == HT_ENCRYPTED_EXTENSIONS }",
     ["client_phases_not_server", "server_accepts_no_server_message"]),
    ("downgrade-any-version", "handshake.clvr", "0x004452474e574f44u64 && (w >> 56) <= 1u64", "0x004452474e574f44u64 && (w >> 56) <= 2u64",
     ["downgrade_exact", "downgrade_bytes", "downgrade_last_byte"]),
    ("ext-span-short", "handshake.clvr", "{ EXT_BAD } else { p +% 4u64 +% l }", "{ EXT_BAD } else { p +% 3u64 +% l }",
     ["ext_span_in_bounds"]),
    ("ku-one-more", "handshake.clvr", "Bool = prev < KU_MAX", "Bool = prev <= KU_MAX",
     ["key_update_bounded", "key_update_refused_at_limit"]),
    ("hybrid-share-no-x25519", "kex.clvr", "{ EK_LEN +% X25519_LEN }", "{ EK_LEN }",
     ["hybrid_share_sizes", "share_len_cases", "hybrid_x25519_tail"]),
    ("label-too-long", "hkdf.clvr", "labelLen <= 249u64", "labelLen <= 250u64",
     ["label_info_fits", "label_ctx_exact"]),
    ("diff-and", "layout.clvr", "inline fun diffStep(acc: U8, a: U8, b: U8): U8 = acc | (a ^ b)",
     "inline fun diffStep(acc: U8, a: U8, b: U8): U8 = acc | (a & b)",
     ["diff_reflexive", "diff_zero_iff_equal", "diff_secret_matches_public"]),
    ("diff-secret-forgets", "layout.clvr", "Secret<U8>): Secret<U8> = acc | (a ^ b)", "Secret<U8>): Secret<U8> = a ^ b",
     ["diff_secret_zero_iff_equal", "diff_secret_matches_public", "diff_secret_zero_check"]),
    ("compress10-shift", "mlkem.clvr", "((((x.toU64() << 10) +% 1665u64)", "((((x.toU64() << 9) +% 1665u64)",
     ["compress10_spec"]),
    ("compress4-rounding", "mlkem.clvr", "((((x.toU64() << 4) +% 1665u64) *% 80635u64) >> 28)",
     "((((x.toU64() << 4) +% 1665u64) *% 80635u64) >> 27)",
     ["compress4_spec", "compress4_bounded", "compress4_pack_lossless"]),
    ("lower-off-by-one", "x509.clvr", "{ x +% 32u64 } else { x }", "{ x +% 31u64 } else { x }",
     ["lower_only_letters", "lower_folds_case_only", "case_diff_letters"]),
    ("der-len-not-minimal", "x509.clvr", "if ((l1 & 255u64) < 0x80u64) { DER_BAD }", "if ((l1 & 255u64) < 0x7Fu64) { DER_BAD }",
     ["der_len_minimal", "der_len_complete"]),
]


def main():
    only = set(sys.argv[1:])
    work = os.path.join(HERE, "out", "mutants")
    survived = []
    for name, f, old, new, laws in MUTANTS:
        if only and name not in only:
            continue
        shutil.rmtree(work, ignore_errors=True)
        shutil.copytree(os.path.join(HERE, "src"), os.path.join(work, "src"))
        path = os.path.join(work, "src", f)
        text = open(path).read()
        if text.count(old) != 1:
            print(f"FAIL {name}: the original text occurs {text.count(old)} times in src/{f}")
            sys.exit(2)
        open(path, "w").write(text.replace(old, new))
        r = subprocess.run([os.path.join(HERE, "tools", "prove.sh"), path, os.path.join(work, "proofs.json")],
                           capture_output=True, text=True)
        failed = {
            ln.split()[1] for ln in r.stdout.splitlines()
            if ln.startswith("FAILED") and "false: the SAT solver found inputs" in ln
        }
        caught = sorted(failed & set(laws))
        if caught:
            print(f"killed   {name:24} src/{f}: {', '.join(caught)}")
        else:
            print(f"SURVIVED {name:24} src/{f}: refuted {sorted(failed) or 'none'}")
            print(r.stdout + r.stderr, end="")
            survived.append(name)
    shutil.rmtree(work, ignore_errors=True)
    if survived:
        print(f"{len(survived)} mutant(s) survived: {', '.join(survived)}")
        sys.exit(1)
    print("every mutant killed")


if __name__ == "__main__":
    main()
