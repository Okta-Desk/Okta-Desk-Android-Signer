"""Prepare reviewed APK bytes and exchange them as authenticated CMS envelopes."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import urlopen
from zipfile import ZipFile, ZipInfo, ZIP_STORED, ZIP_DEFLATED

MAX_APK = 24 * 1024 * 1024
SIGN = Path(__file__).with_name("sign.py")
PINNED_SIGN_TOOL = "29b683170d34f91ae67e9d152ea7b726e61f999504bc2da3d4f44854f051b947"


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def quiet(*args, **kwargs):
    return subprocess.check_output(args, **kwargs)


def version(name, code):
    require(
        isinstance(name, str)
        and re.fullmatch(
            r"(?:0|[1-9]\d{0,6})(?:\.(?:0|[1-9]\d{0,6})){2}", name, re.ASCII
        ),
        "Invalid version name",
    )
    require(
        type(code) is int and 12 <= code <= 2100000000, "Invalid versionCode for Mobile"
    )


def public_cert(encoded, path):
    require(
        isinstance(encoded, str) and len(encoded) <= 8192,
        "Invalid transport certificate",
    )
    raw = base64.b64decode(encoded, validate=True)
    require(256 <= len(raw) <= 6144, "Invalid transport certificate length")
    pem = quiet("openssl", "x509", "-inform", "DER", "-outform", "PEM", input=raw)
    require(
        quiet("openssl", "x509", "-outform", "DER", input=pem) == raw,
        "Expected exactly one certificate",
    )
    quiet("openssl", "x509", "-checkend", "0", "-noout", input=pem)
    info = quiet("openssl", "x509", "-noout", "-text", input=pem).decode()
    require(
        "Public Key Algorithm: rsaEncryption" in info
        and re.search(r"Public-Key: \((3072|4096) bit\)", info),
        "Use a 3072- or 4096-bit RSA transport certificate",
    )
    path.write_bytes(pem)
    return hashlib.sha256(raw).hexdigest()


def new_recipient(directory):
    key, cert = directory / "delivery.key", directory / "delivery.pem"
    require(
        not key.exists() and not cert.exists(),
        "Choose a new private directory for this request",
    )
    quiet(
        "openssl",
        "req",
        "-new",
        "-x509",
        "-newkey",
        "rsa:3072",
        "-nodes",
        "-days",
        "30",
        "-subj",
        "/CN=Okta-Desk one-request APK delivery",
        "-keyout",
        str(key),
        "-out",
        str(cert),
        stderr=subprocess.DEVNULL,
    )
    return base64.b64encode(
        quiet("openssl", "x509", "-in", cert, "-outform", "DER")
    ).decode("ascii")


def encrypt(source, dest, cert):
    quiet(
        "openssl",
        "cms",
        "-encrypt",
        "-binary",
        "-outform",
        "DER",
        "-aes-256-gcm",
        "-in",
        source,
        "-out",
        dest,
        "-recip",
        cert,
        "-keyopt",
        "rsa_padding_mode:oaep",
        "-keyopt",
        "rsa_oaep_md:sha256",
    )


def decrypt(source, dest, key, cert):
    quiet(
        "openssl",
        "cms",
        "-decrypt",
        "-binary",
        "-inform",
        "DER",
        "-recip",
        cert,
        "-inkey",
        key,
        "-in",
        source,
        "-out",
        dest,
    )


def normalize(source, destination, work):
    # aapt/zip put build times into ZIP headers. Rebuild only container metadata, then align again.
    raw = work / "canonical.zip"
    with ZipFile(source) as before, ZipFile(raw, "x") as after:
        members = before.infolist()
        require(
            len({i.filename for i in members}) == len(members)
            and sum(i.file_size for i in members) <= MAX_APK * 5,
            "Unexpected unsigned APK layout",
        )
        for original in sorted(members, key=lambda x: x.filename):
            require(
                not original.filename.upper().startswith("META-INF/")
                and original.compress_type in (ZIP_STORED, ZIP_DEFLATED),
                "Expected unsigned APK",
            )
            entry = ZipInfo(original.filename, (2000, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            after.writestr(
                entry,
                before.read(original),
                compress_type=original.compress_type,
                compresslevel=9,
            )
    tools = Path(os.environ["ANDROID_BUILD_TOOLS_DIR"])
    quiet(tools / "zipalign", "-p", "4", raw, destination)
    quiet(tools / "zipalign", "-c", "-p", "4", destination)
    require(
        destination.stat().st_size <= MAX_APK, "APK exceeds the reviewed size limit"
    )


def prepare_maven_cache(lock_file, cache):
    """Use Google's public Maven Central mirror on cold caches. The application rechecks every pin."""
    cache.mkdir(parents=True, exist_ok=True)
    host = "maven-central.storage-download.googleapis.com"
    for artifact in json.loads(lock_file.read_text()):
        url = urlsplit(artifact["url"])
        if url.scheme != "https" or url.netloc != "repo.maven.apache.org":
            continue
        pin = artifact["sha256"]
        require(
            re.fullmatch(r"[0-9a-f]{64}", pin)
            and re.fullmatch(r"/maven2/[A-Za-z0-9._+/-]+", url.path)
            and ".." not in url.path.split("/"),
            "Unexpected Maven lock entry",
        )
        dest = cache / (pin + "-" + Path(url.path).name)
        if dest.exists():
            require(sha(dest) == pin, "Cached dependency differs from the lock file")
            continue
        try:
            with urlopen("https://" + host + url.path, timeout=30) as response:
                final = urlsplit(response.geturl())
                require(
                    final.scheme == "https" and final.netloc == host,
                    "Unexpected Maven mirror redirect",
                )
                data = response.read(10 * 1024 * 1024 + 1)
        except (URLError, TimeoutError):
            # The normal application downloader can still use the locked canonical URL.
            continue
        require(
            len(data) <= 10 * 1024 * 1024 and hashlib.sha256(data).hexdigest() == pin,
            "Maven mirror digest mismatch",
        )
        with tempfile.NamedTemporaryFile(dir=cache, delete=False) as staged:
            tmp = Path(staged.name)
            try:
                staged.write(data)
                staged.flush()
                os.replace(tmp, dest)
            finally:
                tmp.unlink(missing_ok=True)


def build(checkout, revision, name, code, output, test_ca=None):
    version(name, code)
    require(re.fullmatch("[a-f0-9]{40}", revision), "Use a full source SHA")
    require(
        quiet("git", "-C", checkout, "rev-parse", revision + "^{commit}")
        .decode()
        .strip()
        == revision,
        "Unknown source SHA",
    )
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        source = work / "source"
        source.mkdir()
        tar = work / "source.tar"
        quiet(
            "git",
            "-C",
            checkout,
            "archive",
            "--output=" + str(tar),
            revision,
            "android",
        )
        with tarfile.open(tar) as archive:
            require(
                all(i.isfile() or i.isdir() for i in archive),
                "Unexpected Android source entry",
            )
            archive.extractall(source, filter="data")
        args = [
            sys.executable,
            source / "android/mobile/build.py",
            "--version-name",
            name,
            "--version-code",
            str(code),
        ]
        if test_ca:
            args += ["--test-ca", test_ca]
        cache = Path(
            os.environ.get(
                "DESK_ANDROID_MAVEN_CACHE",
                Path.home() / ".cache/okta-desk-android/maven",
            )
        ).resolve()
        prepare_maven_cache(source / "android/twa/libraries.lock.json", cache)
        if code >= 14:
            prepare_maven_cache(source / "android/mobile/push/libraries.lock.json", cache)
        build_env = dict(os.environ, DESK_ANDROID_MAVEN_CACHE=str(cache))
        subprocess.run([*args, work / "raw.apk"], check=True, env=build_env)
        normalize(work / "raw.apk", output, work)


def request_fields(req):
    require(
        type(req) is dict
        and set(req)
        == {"source", "versionName", "versionCode", "unsignedSha256", "recipient"},
        "Invalid signing request fields",
    )
    require(
        isinstance(req["source"], str) and re.fullmatch("[0-9a-f]{40}", req["source"]),
        "Invalid source SHA",
    )
    require(
        isinstance(req["unsignedSha256"], str)
        and re.fullmatch("[0-9a-f]{64}", req["unsignedSha256"]),
        "Invalid APK SHA-256",
    )
    version(req["versionName"], req["versionCode"])
    with tempfile.TemporaryDirectory() as tmp:
        return public_cert(req["recipient"], Path(tmp) / "cert.pem")


def sign_and_wrap(req, unsigned, output, store_bytes, password, pin, test=False):
    request_fields(req)
    require(
        sha(unsigned) == req["unsignedSha256"],
        "Unsigned APK differs from the independently approved SHA-256",
    )
    require(sha(SIGN) == PINNED_SIGN_TOOL, "Unreviewed signing tool")
    require(
        re.fullmatch("[0-9a-f]{64}", pin)
        and 0 < len(store_bytes) <= 36 * 1024
        and password,
        "Incomplete Android enrollment",
    )
    require(not output.exists(), "Choose a new output directory")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        store = work / "signer.p12"
        password_file = work / "password"
        signed = work / "signed.apk"
        store.write_bytes(store_bytes)
        password_file.write_bytes(password)
        password_file.chmod(0o600)
        store.chmod(0o600)
        cert = work / "recipient.pem"
        delivery_pin = public_cert(req["recipient"], cert)
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(
                ("OKTA_", "GITHUB_TOKEN", "GH_TOKEN", "ACTIONS_RUNTIME_")
            )
        }
        env["OKTA_MOBILE_PASSWORD_FILE"] = str(password_file)
        cmd = [
            sys.executable,
            "-I",
            SIGN,
            "--store",
            store,
            "--cert-sha256",
            pin,
            "--approved-sha256",
            req["unsignedSha256"],
            "--version-name",
            req["versionName"],
            "--version-code",
            str(req["versionCode"]),
        ]
        if test:
            cmd.append("--rehearsal")
        result = subprocess.run([*cmd, unsigned, signed], env=env, capture_output=True)
        if result.returncode:
            allowed = (
                "Keystore certificate differs from owner's pin",
                "Wrong package or version",
                "Test and staff APKs must use the corresponding signing mode",
                "Unexpected permissions",
                "Signed certificate mismatch",
            )
            lines = result.stderr.decode(errors="replace").splitlines()
            reason = next(
                (message for message in allowed if "ValueError: " + message in lines),
                "Trusted Android signer rejected the APK",
            )
            raise ValueError(reason)
        store.unlink()
        password_file.unlink()
        wrapped = work / "signed.cms"
        encrypt(signed, wrapped, cert)
        receipt = {
            "package": "ru.oktabrew.desk.mobile",
            "source": req["source"],
            "versionName": req["versionName"],
            "versionCode": req["versionCode"],
            "unsignedSha256": sha(unsigned),
            "signedSha256": sha(signed),
            "certificateSha256": pin,
            "recipientSha256": delivery_pin,
            "encryptedSha256": sha(wrapped),
            "testOnly": test,
        }
        output.mkdir(mode=0o700)
        shutil.copyfile(wrapped, output / "signed.cms")
        (output / "receipt.json").write_text(json.dumps(receipt, sort_keys=True) + "\n")
        return receipt


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="operation", required=True)
    new = sub.add_parser("prepare")
    new.add_argument("checkout", type=Path)
    new.add_argument("source")
    new.add_argument("name")
    new.add_argument("code", type=int)
    new.add_argument("directory", type=Path)
    op = sub.add_parser("open")
    op.add_argument("directory", type=Path)
    op.add_argument("delivery", type=Path)
    op.add_argument("--cert-sha256", required=True)
    args = p.parse_args()
    d = args.directory.resolve()
    require(
        not any(
            (x / ".git").is_file()
            or (x / ".git/HEAD").is_file()
            or ((x / "HEAD").is_file() and (x / "objects").is_dir())
            for x in (d, *d.parents)
        ),
        "Choose a private directory outside Git",
    )
    if args.operation == "prepare":
        d.mkdir(mode=0o700, parents=True, exist_ok=False)
        unsigned = d / "unsigned.apk"
        build(args.checkout, args.source, args.name, args.code, unsigned)
        req = {
            "source": args.source,
            "versionName": args.name,
            "versionCode": args.code,
            "unsignedSha256": sha(unsigned),
            "recipient": new_recipient(d),
        }
        request_fields(req)
        (d / "request.json").write_text(json.dumps(req, indent=2) + "\n")
        print("Public request:", d / "request.json")
    else:
        req = json.loads((d / "request.json").read_text())
        delivery = args.delivery.resolve()
        receipt = json.loads((delivery / "receipt.json").read_text())
        enc = delivery / "signed.cms"
        require(
            receipt["source"] == req["source"]
            and receipt["versionCode"] == req["versionCode"]
            and receipt["versionName"] == req["versionName"]
            and receipt["unsignedSha256"] == req["unsignedSha256"]
            and receipt["recipientSha256"] == request_fields(req)
            and sha(enc) == receipt["encryptedSha256"]
            and receipt["certificateSha256"] == args.cert_sha256
            and re.fullmatch("[0-9a-f]{64}", args.cert_sha256),
            "Receipt differs from the request or public signing pin",
        )
        dest = d / "signed.apk"
        require(not dest.exists(), "Destination already exists")
        with tempfile.TemporaryDirectory(dir=d) as tmp:
            f = Path(tmp) / "signed.apk"
            decrypt(enc, f, d / "delivery.key", d / "delivery.pem")
            require(sha(f) == receipt["signedSha256"], "Delivered APK digest mismatch")
            jar = Path(os.environ["ANDROID_BUILD_TOOLS_DIR"]) / "lib/apksigner.jar"
            report = quiet(
                "java", "-jar", jar, "verify", "-Werr", "--verbose", "--print-certs", f
            ).decode()
            require(
                re.findall(
                    r"^Signer #\d+ certificate SHA-256 digest: (\w+)$", report, re.M
                )
                == [args.cert_sha256]
                and all(
                    re.search(rf"^Verified using {s} scheme .*: true$", report, re.M)
                    for s in ("v1", "v2", "v3")
                ),
                "Delivered APK signature mismatch",
            )
            with ZipFile(d / "unsigned.apk") as a, ZipFile(f) as b:
                require(
                    sha(d / "unsigned.apk") == req["unsignedSha256"]
                    and set(a.namelist())
                    == {n for n in b.namelist() if not n.startswith("META-INF/")}
                    and all(a.read(n) == b.read(n) for n in a.namelist()),
                    "Delivered APK contents differ from the operator build",
                )
            os.link(f, dest)
        print("OKTA_MOBILE_DELIVERY_VERIFIED", sha(dest))


if __name__ == "__main__":
    main()
