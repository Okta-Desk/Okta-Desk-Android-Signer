"""Read reviewed GitHub metadata, dispatch a separate disposable builder, capture only encrypted bytes."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import time
from zipfile import ZipFile

import mobile

SIGNER = "Okta-Desk/Okta-Desk-Android-Signer"
SOURCE = "afinon999-rgb/Okta-Desk"
OWNER_ID = 360002955
MAX_ENVELOPE = mobile.MAX_APK + 65536


def api(path):
    return json.loads(mobile.quiet("gh", "api", path))


def exact_one(values, message):
    mobile.require(len(values) == 1, message)
    return values[0]


def json_body(path):
    return json.loads(Path(path).read_text())


def positive(number):
    return type(number) is int and number > 0


def checked_request(pr, files, reviewers, root):
    mobile.require(
        pr.get("merged") is True
        and pr["base"]["repo"]["full_name"].lower() == SIGNER.lower()
        and pr["base"]["ref"] == "main"
        and pr["merged_by"]["id"] == OWNER_ID,
        "A merged request reviewed by the owner is required",
    )
    mobile.require(
        isinstance(reviewers, dict)
        and set(reviewers) <= {"codex", "kimi"}
        and all(positive(i) and i != OWNER_ID for i in reviewers.values())
        and len(set(reviewers.values())) == len(reviewers)
        and pr["user"]["id"] in reviewers.values(),
        "Request author is not independently enrolled",
    )
    author = next(name for name, uid in reviewers.items() if uid == pr["user"]["id"])
    f = exact_one(files, "A request PR must add just its manifest")
    path = f["filename"]
    m = re.fullmatch(r"requests/([1-9][0-9]{0,9})\.json", path)
    mobile.require(
        m and f["status"] == "added" and pr.get("changed_files") == 1,
        "A request PR must add one new numbered manifest",
    )
    raw = (root / path).read_bytes()
    mobile.require(len(raw) < 16384, "Oversized request")
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    mobile.require(blob == f["sha"], "Current request differs from the merged PR")
    req = json.loads(raw)
    recipient = mobile.request_fields(req)
    mobile.require(
        str(req["versionCode"]) == m[1], "versionCode must match the request filename"
    )
    for other in (root / "requests").glob("*.json"):
        mobile.require(
            other.stem.isascii()
            and other.stem.isdigit()
            and int(other.stem) <= req["versionCode"],
            "A newer Android signing request exists",
        )
    return req, author, recipient


def gate():
    root = Path.cwd()
    sha = os.environ["GITHUB_SHA"]
    event = json_body(os.environ["GITHUB_EVENT_PATH"])
    repo = "repos/" + SIGNER
    mobile.require(
        os.environ["GITHUB_REPOSITORY"] == SIGNER
        and os.environ["GITHUB_REF"] == "refs/heads/main",
        "Expected signer main",
    )
    if os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        n = event["inputs"]["request_pr"]
        mobile.require(re.fullmatch("[1-9][0-9]{0,8}", n), "Invalid PR number")
    else:
        linked = api(f"{repo}/commits/{sha}/pulls")
        n = exact_one(
            [pr["number"] for pr in linked if pr.get("merge_commit_sha") == sha],
            "Expected a merged request PR",
        )
    pr = api(f"{repo}/pulls/{n}")
    files = api(f"{repo}/pulls/{n}/files?per_page=2")
    req, author, recipient = checked_request(
        pr, files, json_body(root / "requesters.json"), root
    )
    main = api(repo + "/branches/main")
    env = api(repo + "/environments/android-signing")
    rules = env["protection_rules"]
    reviews = [r for r in rules if r["type"] == "required_reviewers"]
    ids = [
        u["reviewer"]["id"]
        for r in reviews
        for u in r["reviewers"]
        if u["type"] == "User"
    ]
    branches = api(
        repo + "/environments/android-signing/deployment-branch-policies?per_page=100"
    )
    mobile.require(
        main["commit"]["sha"] == sha and main["protected"] is True,
        "Signing requires current protected main",
    )
    mobile.require(
        env.get("can_admins_bypass") is False
        and len(reviews) == 1
        and len(reviews[0]["reviewers"]) == 1
        and ids == [OWNER_ID]
        and env["deployment_branch_policy"]["custom_branch_policies"] is True
        and branches["total_count"] == 1
        and [(b["type"], b["name"]) for b in branches["branch_policies"]]
        == [("branch", "main")],
        "Owner review or main-only deployment policy is missing",
    )
    ancestry = api(f"repos/{SOURCE}/compare/{req['source']}...main?per_page=1")
    mobile.require(
        ancestry["status"] in ("ahead", "identical")
        and ancestry["merge_base_commit"]["sha"] == req["source"],
        "Source is not part of application main",
    )
    if "REQUEST" in os.environ:
        mobile.require(
            req == json.loads(os.environ["REQUEST"]),
            "Approved request changed while waiting",
        )
    published = api(f"repos/{SOURCE}/contents/android/release.json?ref=main")
    actual = json.loads(base64.b64decode(published["content"]))
    mobile.require(
        positive(actual.get("versionCode"))
        and req["versionCode"] > actual["versionCode"],
        "versionCode must exceed the published Android registry",
    )
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        print("request=" + json.dumps(req, separators=(",", ":")), file=f)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        print(
            f"Request PR #{n} · {author}\n\nSource `{req['source']}` · Mobile {req['versionName']} ({req['versionCode']})\n\nUnsigned SHA-256 `{req['unsignedSha256']}`\n\nReturn certificate SHA-256 `{recipient}`",
            file=f,
        )


def trusted_run(r, nonce, sha, workflow_id):
    return (
        r["event"] == "workflow_dispatch"
        and r["display_title"] == "unsigned-" + nonce
        and r["head_sha"] == sha
        and r["head_branch"] == "main"
        and r["workflow_id"] == workflow_id
    )


def fetch_input(req, work):
    mobile.request_fields(req)
    sha = os.environ["GITHUB_SHA"]
    nonce = secrets.token_hex(16)
    public = mobile.new_recipient(work)
    repo = "repos/" + SIGNER
    builder = api(repo + "/actions/workflows/build-mobile.yml")
    mobile.require(builder["state"] == "active", "Unsigned builder is not enabled")
    payload = {
        "ref": "main",
        "inputs": {
            "nonce": nonce,
            "source": req["source"],
            "version_name": req["versionName"],
            "version_code": str(req["versionCode"]),
            "recipient": public,
        },
    }
    mobile.quiet(
        "gh",
        "api",
        "-X",
        "POST",
        repo + "/actions/workflows/build-mobile.yml/dispatches",
        "--input",
        "-",
        input=json.dumps(payload).encode(),
    )
    deadline = time.monotonic() + 15 * 60
    run_id = None
    while time.monotonic() < deadline:
        if run_id is None:
            runs = api(
                repo
                + "/actions/workflows/build-mobile.yml/runs?branch=main&event=workflow_dispatch&per_page=100"
            )["workflow_runs"]
            hits = [r for r in runs if trusted_run(r, nonce, sha, builder["id"])]
            mobile.require(len(hits) <= 1, "Ambiguous candidate run")
            if hits:
                run_id = hits[0]["id"]
        if run_id is not None:
            r = api(f"{repo}/actions/runs/{run_id}")
            mobile.require(
                trusted_run(r, nonce, sha, builder["id"]), "Builder provenance changed"
            )
            if r["status"] == "completed":
                mobile.require(
                    r["conclusion"] == "success", "Separate candidate build failed"
                )
                break
        time.sleep(8)
    else:
        raise TimeoutError("Separate candidate build did not complete in 15 minutes")
    artifacts = api(f"{repo}/actions/runs/{run_id}/artifacts")["artifacts"]
    a = exact_one(
        [a for a in artifacts if a["name"] == "unsigned-" + nonce and not a["expired"]],
        "Missing encrypted candidate",
    )
    mobile.require(
        0 < a["size_in_bytes"] < MAX_ENVELOPE + 65536, "Invalid artifact size"
    )
    archive = mobile.quiet("gh", "api", f"{repo}/actions/artifacts/{a['id']}/zip")
    mobile.require(
        len(archive) <= MAX_ENVELOPE + 65536
        and a.get("digest") == "sha256:" + hashlib.sha256(archive).hexdigest(),
        "Artifact digest mismatch",
    )
    with ZipFile(io.BytesIO(archive)) as z:
        item = exact_one(z.infolist(), "Unexpected artifact members")
        mobile.require(
            item.filename == "unsigned.cms" and 0 < item.file_size <= MAX_ENVELOPE,
            "Unexpected encrypted artifact",
        )
        (work / "unsigned.cms").write_bytes(z.read(item))
    mobile.decrypt(
        work / "unsigned.cms",
        work / "unsigned.apk",
        work / "delivery.key",
        work / "delivery.pem",
    )
    mobile.require(
        mobile.sha(work / "unsigned.apk") == req["unsignedSha256"],
        "Candidate differs from the approved SHA-256",
    )
    (work / "delivery.key").unlink()
    print("Verified separately built unsigned APK, run", run_id, flush=True)


def worker():
    work = Path(os.environ["RUNNER_TEMP"]) / "okta-worker"
    work.mkdir(mode=0o700)
    n = os.environ["NONCE"]
    mobile.require(re.fullmatch("[0-9a-f]{32}", n), "Invalid build nonce")
    raw = os.environ["VERSION_CODE"]
    mobile.require(re.fullmatch("[1-9][0-9]{0,9}", raw), "Invalid version code")
    mobile.public_cert(os.environ["RECIPIENT"], work / "recipient.pem")
    mobile.build(
        Path("application"),
        os.environ["SOURCE"],
        os.environ["VERSION_NAME"],
        int(raw),
        work / "unsigned.apk",
    )
    mobile.encrypt(work / "unsigned.apk", work / "unsigned.cms", work / "recipient.pem")
    (work / "unsigned.apk").unlink()


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser()
    p.add_argument("command", choices=["gate", "fetch", "sign", "worker"])
    a = p.parse_args()
    if a.command == "gate":
        gate()
        return
    if a.command == "worker":
        worker()
        return
    work = Path(os.environ["RUNNER_TEMP"]) / "okta-private"
    req = json.loads(os.environ["REQUEST"])
    mobile.request_fields(req)
    if a.command == "fetch":
        work.mkdir(mode=0o700)
        fetch_input(req, work)
    else:
        store = base64.b64decode(
            os.environ.pop("OKTA_MOBILE_KEYSTORE_B64"), validate=True
        )
        pwd = os.environ.pop("OKTA_MOBILE_KEYSTORE_PASSWORD").encode()
        pin = os.environ.pop("OKTA_MOBILE_CERT_SHA256").lower()
        receipt = mobile.sign_and_wrap(
            req, work / "unsigned.apk", work / "delivery", store, pwd, pin
        )
        print("Signed Mobile", receipt["versionCode"], receipt["signedSha256"])


if __name__ == "__main__":
    main()
