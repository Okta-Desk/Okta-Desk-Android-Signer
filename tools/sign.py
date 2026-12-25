"""Sign an already reviewed Mobile APK on the owner's trusted signer. The submitted Android app is never built on this host."""

import argparse
import getpass
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile


PACKAGE = "ru.oktabrew.desk.mobile"
ALIAS = "okta-desk-mobile"
PERMISSIONS = {"android.permission.INTERNET", "android.permission.POST_NOTIFICATIONS", "android.permission.RECORD_AUDIO"}
FIREBASE_PERMISSIONS = {"android.permission.ACCESS_NETWORK_STATE", "android.permission.WAKE_LOCK",
                        "com.google.android.c2dm.permission.RECEIVE"}


def manifest_values(tree, attribute):
    return re.findall(rf"^\s*A: [^\n]*:{attribute}\([^)]*\)=([^\n]+)", tree, re.M)


def check_notification_components(tree, installer=False, retry_job=False):
    expected = {
        ("activity", ".DeskActivity"): ("true", ""),
        ("activity", ".DeskPermissionSettings"): ("true", ""),
        ("activity", ".DeskPushActivity"): ("true", ""),
        ("activity", ".DeskWebActivity"): ("false", ""),
        ("activity", "com.google.androidbrowserhelper.trusted.FocusActivity"): ("false", ""),
        ("activity", "com.google.androidbrowserhelper.trusted.NotificationPermissionRequestActivity"): ("false", ""),
        ("provider", ".CameraFiles"): ("false", ""),
        ("service", ".DeskNotifications"): ("true", ""),
        ("service", ".DeskPushService"): ("false", ""),
        ("service", "com.google.firebase.components.ComponentDiscoveryService"): ("false", ""),
        ("receiver", "com.google.firebase.iid.FirebaseInstanceIdReceiver"): ("true", "com.google.android.c2dm.permission.SEND"),
        ("service", "com.google.android.datatransport.runtime.scheduling.jobscheduling.JobInfoSchedulerService"):
            ("false", "android.permission.BIND_JOB_SERVICE"),
        ("receiver", "com.google.android.datatransport.runtime.scheduling.jobscheduling.AlarmManagerSchedulerBroadcastReceiver"):
            ("false", ""),
        ("service", "com.google.android.datatransport.runtime.backends.TransportBackendDiscovery"): ("false", ""),
    }
    if retry_job:
        expected[("service", ".DeskPushRetryJob")] = ("false", "android.permission.BIND_JOB_SERVICE")
    if installer:
        expected.update({("activity", ".MobileUpdateActivity"):("true", ""),
                         ("activity", ".MobileInstallerActivity"):("false", ""),
                         ("provider", ".MobileUpdateFiles"):("false", "")})
        blocks = re.findall(r'E: provider [^\n]*\n((?:\s*A: [^\n]+\n)*)', tree)
        updates = [block for block in blocks if '".MobileUpdateFiles"' in block]
        require(len(updates)==1 and [value.split(" (Raw:",1)[0] for value in manifest_values(updates[0], "authorities")]==['"'+PACKAGE+'.update"']
                and manifest_values(updates[0], "grantUriPermissions")==["true"], "Unreviewed update file grant")
    components = re.findall(r"^\s*E: (activity|activity-alias|receiver|service|provider) .*\n((?:\s*A: [^\n]+\n)*)", tree, re.M)
    reviewed = {}
    for kind, attrs in components:
        name = re.search(r':name\([^)]*\)="([^"]+)"', attrs)
        exported = re.search(r':exported\([^)]*\)=(true|false)', attrs)
        permission = re.search(r':permission\([^)]*\)="([^"]+)"', attrs)
        require(name and exported and (kind, name[1]) not in reviewed, "Unreviewed Android component")
        if (kind, name[1]) == ("service", ".DeskPushRetryJob"):
            require(manifest_values(attrs, "exported") == ["false"]
                    and [value.split(" (Raw:", 1)[0] for value in manifest_values(attrs, "permission")]
                    == ['"android.permission.BIND_JOB_SERVICE"'], "Unreviewed push retry job binding")
        reviewed[(kind, name[1])] = (exported[1], permission[1] if permission else "")
    require(reviewed == expected, "Unreviewed Android component or Firebase receiver permission")
    require(manifest_values(tree, "allowBackup") == ["false"] and manifest_values(tree, "usesCleartextTraffic") == ["false"],
            "Native push credentials require protected storage and HTTPS")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*args, env=None):
    return subprocess.check_output(args, env=env)


def private_path(path):
    resolved = path.resolve()
    require(not any((p / ".git").is_file() or (p / ".git/HEAD").is_file() or
                    ((p / "HEAD").is_file() and (p / "objects").is_dir()) for p in resolved.parents),
            "Use private paths outside Git")
    return resolved


def signing_backend(args, signer_jar):
    if args.pkcs11:
        configured = os.environ.get("OKTA_MOBILE_PKCS11_CONFIG")
        require(configured, "The signing host must select its own PKCS#11 configuration")
        config = private_path(Path(configured))
        require(config.is_file(), "Expected an installed PKCS#11 configuration outside Git")
        if os.name == "posix":
            for entry in (config, config.parent):
                info = entry.stat()
                require(info.st_uid in (0, os.geteuid()) and info.st_mode & 0o022 == 0,
                        "The signing account or its administrator must control the PKCS#11 configuration")
        keytool = ["-addprovider", "SunPKCS11", "-providerarg", config, "-storetype", "PKCS11", "-keystore", "NONE"]
        launcher = Path(__file__).with_name("Pkcs11Signer.java").resolve()
        return keytool, ["java", "-cp", signer_jar, launcher, config]
    store = private_path(args.store)
    return (["-storetype", "PKCS12", "-keystore", store],
            ["java", "-jar", signer_jar, "sign", "--ks", store])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approved-sha256", required=True, help="Independent digest of the reviewed unsigned APK")
    parser.add_argument("--cert-sha256", required=True, help="Owner's independently recorded public certificate pin")
    parser.add_argument("--version-name", required=True)
    parser.add_argument("--version-code", type=int, required=True)
    backend = parser.add_mutually_exclusive_group(required=True)
    backend.add_argument("--store", type=Path, help="Local protected PKCS12")
    backend.add_argument("--pkcs11", action="store_true", help="Use the token configured by the signing host")
    parser.add_argument("--rehearsal", action="store_true", help="Require a testOnly loopback fixture")
    parser.add_argument("unsigned", type=Path)
    parser.add_argument("signed", type=Path)
    args = parser.parse_args()
    require(all(re.fullmatch(r"[a-f0-9]{64}", s) for s in (args.approved_sha256, args.cert_sha256)), "Invalid SHA-256")
    source, output = private_path(args.unsigned), private_path(args.signed)
    require(source != output and not output.exists(), "Use a new private destination")
    require(source.is_file() and source.stat().st_size <= 24 * 1024 * 1024, "Invalid APK size")
    tools = Path(os.environ["ANDROID_BUILD_TOOLS_DIR"])
    signer_jar = tools / "lib/apksigner.jar"
    key_source, sign = signing_backend(args, signer_jar)
    aapt = tools / ("aapt2.exe" if os.name == "nt" else "aapt2")
    align = tools / ("zipalign.exe" if os.name == "nt" else "zipalign")
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".desk-sign-") as directory:
        work = Path(directory)
        snapshot, signed = work / "input.apk", work / "signed.apk"
        shutil.copyfile(source, snapshot)
        require(digest(snapshot) == args.approved_sha256, "The input differs from the approved digest")
        # Inspect the captured bytes before asking for access to the private key.
        badging = run(aapt, "dump", "badging", snapshot).decode()
        tree = run(aapt, "dump", "xmltree", snapshot, "--file", "AndroidManifest.xml").decode()
        package = re.search(r"^package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'", badging, re.M)
        require(package and package.groups() == (PACKAGE, str(args.version_code), args.version_name), "Wrong package or version")
        permissions = re.findall(r"^uses-(?:implied-)?permission(?:-sdk-\d+)?: name='([^']+)'", badging, re.M)
        expected = PERMISSIONS | (FIREBASE_PERMISSIONS if args.version_code >= 14 else set()) | ({"android.permission.REQUEST_INSTALL_PACKAGES"} if args.version_code >= 15 else set())
        require(set(permissions) == expected and len(permissions) == len(expected) and
                len(re.findall(r"^\s*E: uses-permission(?:-sdk-\w+)? ", tree, re.M)) == len(expected), "Unexpected permissions")
        if args.version_code >= 14:
            check_notification_components(tree, args.version_code >= 15, args.version_code >= 21)
        require(not any(manifest_values(tree, flag) for flag in ("debuggable", "sharedUserId")),
                "Unexpected Android identity or debug flag")
        test = manifest_values(tree, "testOnly")
        require(test == (["true"] if args.rehearsal else []), "Test and staff APKs must use the corresponding signing mode")
        require(len(manifest_values(tree, "networkSecurityConfig")) == int(args.rehearsal), "Unexpected network trust configuration")
        run(align, "-c", "-p", "4", snapshot)
        with ZipFile(snapshot) as apk:
            require(len(set(apk.namelist())) == len(apk.namelist()) and
                    not any(name.upper().startswith("META-INF/") for name in apk.namelist()), "Expected an unsigned APK")
        env = os.environ.copy()
        password_file = env.get("OKTA_MOBILE_PASSWORD_FILE")
        if password_file:
            password_path = private_path(Path(password_file))
            require(password_path.is_file() and (os.name == "nt" or password_path.stat().st_mode & 0o077 == 0),
                    "Protect the password file or use the interactive prompt")
            keytool_pass = ["-storepass:file", str(password_path)]
            signer_pass = "file:" + str(password_path)
        else:
            require(sys.stdin.isatty(), "Use a private terminal or the protected signer password file")
            env["OKTA_MOBILE_INPUT_PASSWORD"] = getpass.getpass("Keystore passphrase: ")
            keytool_pass = ["-storepass:env", "OKTA_MOBILE_INPUT_PASSWORD"]
            signer_pass = "env:OKTA_MOBILE_INPUT_PASSWORD"
        try:
            cert = run("keytool", "-exportcert", *key_source, "-alias", ALIAS, *keytool_pass, env=env)
            require(hashlib.sha256(cert).hexdigest() == args.cert_sha256, "Keystore certificate differs from owner's pin")
            run(*sign, "--ks-key-alias", ALIAS, "--ks-pass", signer_pass,
                "--v4-signing-enabled", "false", "--out", signed, snapshot, env=env)
        finally:
            env.pop("OKTA_MOBILE_INPUT_PASSWORD", None)
        report = run("java", "-jar", signer_jar, "verify", "-Werr", "--verbose", "--print-certs", signed).decode()
        require(re.findall(r"^Signer #\d+ certificate SHA-256 digest: (\w+)$", report, re.M) == [args.cert_sha256]
                and "Number of signers: 1" in report.splitlines(), "Signed certificate mismatch")
        for scheme in ("v1", "v2", "v3"):
            require(re.search(rf"^Verified using {scheme} scheme .*: true$", report, re.M), f"Missing {scheme} signature")
        run(align, "-c", "-p", "4", signed)
        with ZipFile(snapshot) as before, ZipFile(signed) as after:
            require(set(before.namelist()) == {n for n in after.namelist() if not n.startswith("META-INF/")}
                    and all(before.read(n) == after.read(n) for n in before.namelist()), "Signed payload changed")
        # Publish only a complete file; never replace a concurrent result.
        if os.name == "nt":
            os.rename(signed, output)
        else:
            signed.chmod(0o600)
            os.link(signed, output)
        print(f"OKTA_MOBILE_APK_SIGNED {digest(output)}")


if __name__ == "__main__":
    main()
