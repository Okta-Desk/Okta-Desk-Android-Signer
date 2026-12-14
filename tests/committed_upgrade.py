"""Measure existing WebView data before and after replacement on the disposable CI AVD."""

import json
from pathlib import Path
import subprocess
import threading
import time

PACKAGE = "ru.oktabrew.desk.mobile"


def measure(adb, first, next_apk, work, cert, key, age, next_code):
    from mobile_fixture import Fixture, PAGE, make_server

    # Start with exactly the same synthetic schema and WebView page as the rapid test.
    # After seeding, neither version may recreate a missing preference or attachment.
    condition = b"if (build === 12)"
    if PAGE.count(condition) != 2:
        raise ValueError("Review writes in the pinned app fixture")
    readonly = PAGE.replace(condition, b"if (false)")
    receipts = Path(work) / f"confirmed-{age}.jsonl"

    class PhasedFixture(Fixture):
        def do_GET(self):
            if self.path.split("?", 1)[0] == "/" and self.server.read_only:
                return self.reply(200, readonly, "text/html; charset=utf-8")
            super().do_GET()

    def call(*args, check=True):
        return subprocess.run(
            [*adb, *args], check=check, capture_output=True, text=True, timeout=60
        ).stdout.strip()

    def open_and_read(version):
        previous = len(receipts.read_text().splitlines())
        call("shell", "am", "start", "-W", "-n", PACKAGE + "/.DeskActivity")
        limit = time.monotonic() + 70
        while time.monotonic() < limit:
            for line in receipts.read_text().splitlines()[previous:]:
                result = json.loads(line)
                if result["build"] == version:
                    return {k: result[k] for k in ("preference", "attachment")}
            time.sleep(0.25)
        raise RuntimeError(f"No cold-read proof for build {version}")

    assert (
        "package:" + PACKAGE not in call("shell", "pm", "list", "packages").splitlines()
    )
    report = {"secondsSinceWrite": age}
    with make_server(cert, key, receipts, 0) as server:
        server.RequestHandlerClass = PhasedFixture
        server.read_only = False
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            call("reverse", "tcp:8443", f"tcp:{server.server_port}")
            call("install", "-t", str(first))
            call(
                "shell", "pm", "grant", PACKAGE, "android.permission.POST_NOTIFICATIONS"
            )
            report["seed"] = open_and_read(12)
            if not all(report["seed"].values()):
                raise RuntimeError("The original test data was not written")
            server.read_only = True
            # This is a separate diagnostic comparison. The rapid-install assertion is unchanged.
            if age:
                time.sleep(age)
            call("shell", "input", "keyevent", "KEYCODE_BACK")
            call("shell", "am", "force-stop", PACKAGE)
            if call("shell", "pidof", PACKAGE, check=False):
                raise RuntimeError("The original process is still alive")
            report["coldReadBeforeInstall"] = open_and_read(12)
            if all(report["coldReadBeforeInstall"].values()):
                call("install", "-r", "-t", str(next_apk))
                report["readAfterInstall"] = open_and_read(next_code)
            else:
                report["installHeld"] = True
        finally:
            server.shutdown()
            thread.join()
            call("uninstall", PACKAGE)
    return report
