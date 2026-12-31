"""Exercise the complete private handoff using disposable keys and an optional empty emulator."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import mobile  # noqa: E402 -- local signer tools


READ_RECOVERY_SHA256 = "6d299168e7e8ee76f7968bf5db88bc697ecec763113c7888519defee586aea87"


def register_mobile21_fixture_module(fixture, version_code, source_sha):
    """Serve the pinned application's missing module only for this closed rehearsal."""
    if (version_code, source_sha) != (
        21, "130443e8676251df2efd7fda16ada1bc4d2b463b"
    ):
        return False
    module = fixture.CLIENT / "read-recovery.js"
    mobile.require(
        hashlib.sha256(module.read_bytes()).hexdigest() == READ_RECOVERY_SHA256,
        "Pinned read-recovery.js differs",
    )
    fixture.MODULES["/read-recovery.js"] = module
    return True


def check_device(a, checkout, signed, work, server_cert, server_key):
    import mobile_fixture
    from mobile_fixture import make_server

    register_mobile21_fixture_module(mobile_fixture, a.version_code, a.source_sha)
    runs = []
    failed = []
    adb = [a.adb, "-P", str(a.port), "-s", a.serial]
    if a.trials > 1:
        # Never clear an existing installation. Repetitions are only allowed
        # on the throwaway KVM CI image created specifically by android15.sh.
        mobile.require(
            os.environ.get("GITHUB_ACTIONS") == "true"
            and a.serial == "emulator-5554"
            and mobile.quiet(*adb, "emu", "avd", "name").decode().splitlines()[0]
            == "OktaClean",
            "Repeated installations require the dedicated empty CI emulator",
        )
        initial = set(
            mobile.quiet(*adb, "shell", "pm", "list", "packages").decode().splitlines()
        )
        mobile.require(
            all(
                "package:" + q not in initial
                for q in ("ru.oktabrew.desk", "ru.oktabrew.desk.mobile")
            ),
            "Unexpected existing package",
        )
        from committed_upgrade import measure

        for age in (0, 15):
            comparison = measure(
                adb, signed[0], signed[1], work, server_cert, server_key, age, a.version_code
            )
            print("OKTA_COMMITTED_RECORDS", json.dumps(comparison), flush=True)
            after = comparison.get("readAfterInstall")
            if after is None or not all(after.values()):
                failed.append(f"confirmed-before-install-{age}")
    for trial in range(1, a.trials + 1):
        receipts = work / f"receipts-{trial}.jsonl"
        with make_server(server_cert, server_key, receipts, 0) as fixture:
            thread = threading.Thread(target=fixture.serve_forever, daemon=True)
            thread.start()
            try:
                response = mobile.quiet(
                    sys.executable,
                    checkout / "tests/android/mobile_upgrade.py",
                    "--adb",
                    a.adb,
                    "--port",
                    str(a.port),
                    "--serial",
                    a.serial,
                    "--webview-timeout",
                    "210",
                    "--fixture-port",
                    str(fixture.server_port),
                    "--official",
                    checkout / "android/artifacts/Okta-Desk-1.8.0.apk",
                    "--first",
                    signed[0],
                    "--next",
                    signed[1],
                    "--receipts",
                    receipts,
                    *(["--next-code", str(a.version_code)] if a.version_code != 13 else []),
                )
                runs.append(json.loads(response))
            except subprocess.CalledProcessError:
                failed.append(trial)
            finally:
                fixture.shutdown()
                thread.join()
        # The isolated server accepts only these numeric/Boolean fields.
        proofs = [json.loads(line) for line in receipts.read_text().splitlines()]
        print(
            "OKTA_STORAGE_PROOFS",
            json.dumps({"trial": trial, "records": proofs}),
            flush=True,
        )
        if trial < a.trials:
            for package in ("ru.oktabrew.desk.mobile", "ru.oktabrew.desk"):
                mobile.quiet(*adb, "uninstall", package)
    mobile.require(not failed, f"Android WebView retention failed on trials {failed}")
    return runs


def run():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout", type=Path)
    p.add_argument("--source-sha", default="feccb1b796402b04bc3851fdcb2e33192f9178e6")
    p.add_argument("--version-name", default="2.0.1")
    p.add_argument("--version-code", type=int, choices=(13, 14, 15, 16, 17, 18, 19, 20, 21, 22), default=13)
    p.add_argument("--serial")
    p.add_argument("--adb", default="adb")
    p.add_argument("--port", type=int, default=5037)
    p.add_argument("--trials", type=int, choices=range(1, 6), default=1)
    a = p.parse_args()
    mobile.version(a.version_name, a.version_code)
    checkout = a.checkout.resolve()
    rev = a.source_sha
    mobile.require(
        re.fullmatch(r"[a-f0-9]{40}", rev), "Expected a full application source SHA"
    )
    assert (
        mobile.quiet("git", "-C", checkout, "rev-parse", "HEAD").decode().strip() == rev
    )
    sys.path.insert(0, str(checkout / "tests/android"))
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="okta-closed-mobile-") as tmp:
        work = Path(tmp)
        ca = work / "ca.pem"
        ca_key = work / "ca.key"
        server_cert = work / "localhost.crt"
        server_key = work / "localhost.key"
        csr = work / "localhost.csr"
        mobile.quiet(
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=Synthetic Root",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            ca_key,
            "-out",
            ca,
            stderr=subprocess.DEVNULL,
        )
        mobile.quiet(
            "openssl",
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            server_key,
            "-out",
            csr,
            stderr=subprocess.DEVNULL,
        )
        ext = work / "localhost.ext"
        ext.write_text(
            "subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        )
        mobile.quiet(
            "openssl",
            "x509",
            "-req",
            "-in",
            csr,
            "-CA",
            ca,
            "-CAkey",
            ca_key,
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            ext,
            "-out",
            server_cert,
            stderr=subprocess.DEVNULL,
        )
        password = secrets.token_urlsafe(27).encode()
        (work / "p").write_bytes(password)
        store = work / "temporary.p12"
        alias = "okta-desk-mobile"
        mobile.quiet(
            "keytool",
            "-genkeypair",
            "-alias",
            alias,
            "-keystore",
            store,
            "-storetype",
            "PKCS12",
            "-keyalg",
            "RSA",
            "-keysize",
            "3072",
            "-validity",
            "5",
            "-dname",
            "CN=Isolated APK Rehearsal",
            "-storepass:file",
            work / "p",
            "-noprompt",
            stderr=subprocess.DEVNULL,
        )
        pin = hashlib.sha256(
            mobile.quiet(
                "keytool",
                "-exportcert",
                "-alias",
                alias,
                "-keystore",
                store,
                "-storepass:file",
                work / "p",
            )
        ).hexdigest()
        inbox = work / "inbox"
        inbox.mkdir()
        public = mobile.new_recipient(inbox)
        mobile.public_cert(public, work / "inbox.pem")
        signed = []
        cases = []
        for code, name in ((12, "2.0.0"), (a.version_code, a.version_name)):
            op = work / str(code)
            op.mkdir()
            unsigned = op / "unsigned.apk"
            mobile.build(checkout, rev, name, code, unsigned, ca)
            if code == 12:
                mobile.build(checkout, rev, name, code, work / "independent.apk", ca)
                mobile.require(
                    mobile.sha(unsigned) == mobile.sha(work / "independent.apk"),
                    "Independent build did not reproduce the APK",
                )
            req = {
                "source": rev,
                "versionName": name,
                "versionCode": code,
                "unsignedSha256": mobile.sha(unsigned),
                "recipient": mobile.new_recipient(op),
            }
            (op / "request.json").write_text(json.dumps(req))
            enc = op / "input.cms"
            mobile.encrypt(unsigned, enc, work / "inbox.pem")
            received = op / "received.apk"
            mobile.decrypt(
                enc, received, inbox / "delivery.key", inbox / "delivery.pem"
            )
            assert mobile.sha(received) == req["unsignedSha256"]
            for label, bad, cert, test in [
                ("digest", dict(req, unsignedSha256="0" * 64), pin, True),
                ("certificate", req, "0" * 64, True),
                ("version", dict(req, versionCode=code + 10), pin, True),
                ("staff/test", req, pin, False),
            ]:
                out = op / ("denied-" + label.replace("/", "-"))
                try:
                    mobile.sign_and_wrap(
                        bad, received, out, store.read_bytes(), password, cert, test
                    )
                except ValueError as exc:
                    expected = {
                        "digest": "Unsigned APK differs",
                        "certificate": "Keystore certificate differs",
                        "version": "Wrong package or version",
                        "staff/test": "Test and staff APKs",
                    }
                    if not str(exc).startswith(expected[label]):
                        raise
                else:
                    raise AssertionError("Accepted " + label)
                assert not out.exists()
                cases.append(label)
            out = op / "delivery"
            mobile.sign_and_wrap(
                req, received, out, store.read_bytes(), password, pin, True
            )
            assert {f.name for f in out.iterdir()} == {"signed.cms", "receipt.json"}
            with open(os.devnull, "wb") as null:
                try:
                    subprocess.run(
                        [
                            "openssl",
                            "cms",
                            "-decrypt",
                            "-binary",
                            "-inform",
                            "DER",
                            "-recip",
                            inbox / "delivery.pem",
                            "-inkey",
                            inbox / "delivery.key",
                            "-in",
                            out / "signed.cms",
                        ],
                        check=True,
                        stdout=null,
                        stderr=null,
                    )
                except subprocess.CalledProcessError:
                    cases.append("wrong recipient")
                else:
                    raise AssertionError("Wrong recipient decrypted signed output")
            mobile.quiet(
                sys.executable,
                ROOT / "tools/mobile.py",
                "open",
                op,
                out,
                "--cert-sha256",
                pin,
            )
            signed.append(op / "signed.apk")
        report = {
            "synthetic": True,
            "versions": [12, a.version_code],
            "reproducible": True,
            "apkCertificate": pin,
            "privateRoundTrips": 2,
            "negativeCases": cases,
        }
        if a.serial:
            rounds = check_device(a, checkout, signed, work, server_cert, server_key)
            report["device"] = rounds[0]
            report["deviceTrials"] = len(rounds)
        print(
            "OKTA_CLOSED_REHEARSAL", json.dumps(report, ensure_ascii=True), flush=True
        )


if __name__ == "__main__":
    run()
