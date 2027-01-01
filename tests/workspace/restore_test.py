#!/usr/bin/env python3
"""Workspace save and restore, end to end, in the iOS Simulator.

Two things put Workspace windows back, and neither had a test:

  arrangement  The Desktops applet's Save, read back on every ordinary launch
               (and by its Restore): which windows are open, where, and on
               which Desktop. Terminals included -- as fresh shells, since an
               arrangement carries no processes.
  suspend      Suspend to disk, then the next launch resumes the guest and the
               layout filed beside the image: the same terminals, the same
               tabs, the scrollback, and each tab attached to the SAME live
               shell it had (its $$ is unchanged).
  wayland      The Wayland Desktop: nothing else on it, the other Desktops as
               they were, its session kept through every move, and a relaunch.
  cursor       The terminal's cursor: a theme's color, the shape and blinking
               from Settings, and the same again after a program had its own.

It drives the app through app/WorkspaceTestHooks.m, which is inert unless the
app is launched with ISH_WORKSPACE_TEST=1 -- this script does that.

Usage:
  tests/workspace/restore_test.py --app <path to iSH-AOK.app> [--rootfs <alpine aarch64 minirootfs tarball>]
                                  [--only arrangement|suspend|gpu|wayland|cursor] [--wayland-root <dir>] [--keep]

Build the app first (see the simulator recipe in docs or the memory notes):
  xcodebuild -project iSH-AOK.xcodeproj -scheme iSH-AOK \\
      -configuration Debug-ApplePleaseFixFB19282108 -sdk iphonesimulator \\
      ARCHS=arm64 ONLY_ACTIVE_ARCH=NO ENABLE_DEBUG_DYLIB=NO -derivedDataPath <dd> build

It makes (or reuses) a private simulator, "AOK workspace-restore-test", so it
never touches a simulator anyone else is using. Exit status 0 when every
check passed; each failure is printed.
"""

import argparse
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import time

BUNDLE = "app.ish.iSH-AOK"
SIM_NAME = "AOK workspace-restore-test"
DEVICE_TYPE = "com.apple.CoreSimulator.SimDeviceType.iPad-Pro-13-inch-M5-12GB"
NOTIFY = "app.ish.iSH-AOK.workspace-test"
ROOT_NAME = "wstest"
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def run(*cmd, check=True, capture=True, env=None):
    result = subprocess.run(cmd, check=False, text=True,
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.STDOUT if capture else None, env=env)
    if check and result.returncode != 0:
        raise RuntimeError("%s failed (%d): %s" % (" ".join(cmd), result.returncode, result.stdout))
    return result.stdout or ""


def simctl(*args, **kw):
    return run("xcrun", "simctl", *args, **kw)


class Failures:
    def __init__(self):
        self.items = []

    def check(self, condition, message):
        if condition:
            print("  ok    " + message)
        else:
            print("  FAIL  " + message)
            self.items.append(message)
        return condition


class Sim:
    def __init__(self, app, rootfs, wayland=None):
        self.wayland = wayland
        self.app = app
        self.rootfs = rootfs
        self.udid = None
        self.seq = 0

    # ---- set-up ----------------------------------------------------------

    def ensure_device(self):
        listing = json.loads(simctl("list", "devices", "-j"))
        for devices in listing["devices"].values():
            for device in devices:
                if device["name"] == SIM_NAME and device.get("isAvailable", True):
                    self.udid = device["udid"]
        if self.udid is None:
            runtimes = json.loads(simctl("list", "runtimes", "-j"))["runtimes"]
            ios = [r for r in runtimes if r.get("platform") == "iOS" and r.get("isAvailable")]
            if not ios:
                raise RuntimeError("no iOS simulator runtime")
            self.udid = simctl("create", SIM_NAME, DEVICE_TYPE, ios[-1]["identifier"]).strip()
        state = simctl("list", "devices", self.udid)
        if "(Booted)" not in state:
            simctl("boot", self.udid)
        simctl("bootstatus", self.udid, "-b")

    def install(self):
        # A simulator build carries empty entitlements; without the App Group
        # there is no root container and the guest never boots.
        with tempfile.NamedTemporaryFile("wb", suffix=".plist", delete=False) as f:
            plistlib.dump({"com.apple.security.application-groups": ["group.app.ish.iSH-AOK"]}, f)
            entitlements = f.name
        run("codesign", "--force", "--sign", "-", "--entitlements", entitlements, "--timestamp=none", self.app)
        os.unlink(entitlements)
        simctl("install", self.udid, self.app)
        # One "<group id>\t<path>" line per App Group.
        group_dir = None
        for line in simctl("get_app_container", self.udid, BUNDLE, "groups").splitlines():
            if line.startswith("group.app.ish.iSH-AOK"):
                group_dir = line.split("\t", 1)[-1].strip()
        if group_dir is None:
            raise RuntimeError("no group container after install")
        self.group_dir = group_dir
        root = os.path.join(group_dir, "roots", ROOT_NAME)
        if not os.path.isdir(os.path.join(root, "data")):
            os.makedirs(os.path.dirname(root), exist_ok=True)
            run(os.path.join(REPO, "build", "tools", "fakefsify"), self.rootfs, root)
        name = ROOT_NAME
        if self.wayland:
            name = ROOT_NAME + "-wayland"
            if not os.path.isdir(os.path.join(group_dir, "roots", name)):
                run("cp", "-Rc", os.path.abspath(self.wayland), os.path.join(group_dir, "roots", name))
        self.defaults("write", "Default Root", "-string", name)
        self.defaults("write", "Suspend To Disk", "-bool", "YES")

    def forget_sessions(self):
        """No saved session and no saved arrangement: a launch boots fresh,
        without asking, and opens nothing an earlier run left behind."""
        self.terminate()
        for key in ("ISHWorkspaceSavedDesktops", "ISHWorkspaceSavedLayout", "ISHWorkspaceSavedLayoutTimes"):
            self.defaults("delete", key)
        sessions = os.path.join(self.group_dir, "sessions")
        if os.path.isdir(sessions):
            for name in os.listdir(sessions):
                os.unlink(os.path.join(sessions, name))

    def defaults(self, verb, key, *value):
        # By the app's own plist, as a path domain: `defaults ... app.ish.iSH-AOK`
        # from simctl spawn reads and writes some other file, so a delete there
        # removed nothing and a read said every key was absent.
        domain = os.path.join(self.data_dir(), "Library", "Preferences", BUNDLE)
        simctl("spawn", self.udid, "defaults", verb, domain, key, *value, check=verb != "delete")

    def data_dir(self):
        return simctl("get_app_container", self.udid, BUNDLE, "data").strip()

    def test_dir(self):
        return os.path.join(self.data_dir(), "tmp", "workspace-test")

    # ---- the app ---------------------------------------------------------

    def terminate(self):
        simctl("terminate", self.udid, BUNDLE, check=False)
        time.sleep(1)

    def launch(self):
        self.terminate()
        ready = os.path.join(self.test_dir(), "ready")
        if os.path.exists(ready):
            os.unlink(ready)
        env = dict(os.environ, SIMCTL_CHILD_ISH_WORKSPACE_TEST="1")
        simctl("launch", self.udid, BUNDLE, env=env)
        self.wait(lambda: os.path.exists(ready), 60, "the app to start")
        self.seq = 0

    def running(self):
        return BUNDLE in simctl("spawn", self.udid, "launchctl", "list", check=False)

    def command(self, *words, timeout=30, wait=True):
        self.seq += 1
        seq = "%d-%d" % (int(time.time()), self.seq)
        directory = self.test_dir()
        result = os.path.join(directory, "result-%s.json" % seq)
        with open(os.path.join(directory, "cmd.txt"), "w") as f:
            f.write("%s %s\n" % (seq, " ".join(str(w) for w in words)))
        simctl("spawn", self.udid, "notifyutil", "-p", NOTIFY)
        if not wait:
            return None
        self.wait(lambda: os.path.exists(result), timeout, "an answer to %s" % words[0])
        with open(result) as f:
            answer = json.load(f)
        os.unlink(result)
        if not answer.get("ok"):
            raise RuntimeError("%s: %s" % (" ".join(str(w) for w in words), answer))
        return answer

    def dump(self):
        return self.command("dump")

    @staticmethod
    def wait(predicate, timeout, what):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if predicate():
                    return
            except Exception:
                pass
            time.sleep(0.5)
        raise RuntimeError("timed out waiting for " + what)

    # ---- helpers on a dump ----------------------------------------------

    @staticmethod
    def terminals(dump):
        return [w for w in dump.get("windows", []) if w.get("kind") == "terminal"]

    def wait_for_terminals(self, count, timeout=90):
        holder = {}

        def ready():
            d = self.dump()
            terms = self.terminals(d)
            if len(terms) >= count and all(t.get("tabs") for t in terms):
                holder["dump"] = d
                return True
            return False
        self.wait(ready, timeout, "%d terminal window(s)" % count)
        return holder["dump"]

    def wait_for_text(self, window_id, tab, text, timeout=60):
        def shows():
            for w in self.terminals(self.dump()):
                if w["id"] == window_id and tab < len(w["tabs"]):
                    return text in w["tabs"][tab].get("contents", "")
            return False
        self.wait(shows, timeout, "%r in window %s tab %d" % (text, window_id, tab))

    def enter_workspace(self):
        if not self.dump().get("workspace"):
            self.command("workspace")
            self.wait(lambda: self.dump().get("workspace"), 30, "the Workspace")


def frame_close(a, b, slack=0.02):
    return all(abs(a[k] - b[k]) <= slack for k in ("x", "y", "width", "height"))


def window_with(dump, marker):
    """The terminal window one of whose tabs shows marker, and that tab."""
    for w in Sim.terminals(dump):
        for index, tab in enumerate(w["tabs"]):
            if marker in tab.get("contents", ""):
                return w, index
    return None, None


def build_scenario(sim, tag, extra=0):
    """Two terminals: A alone on Desktop 2, B with two tabs on Desktop 1; and
    `extra` more two-tab windows, C1.., on Desktop 1 where they open.

    Returns {name: (window id, tab, shell pid)} and the dump."""
    sim.enter_workspace()
    # Anything already open stays; the markers tell ours apart.
    before = {w["id"] for w in sim.terminals(sim.dump())}
    sim.command("open-terminal")
    sim.command("open-terminal")
    d = sim.wait_for_terminals(len(before) + 2)
    new = [w for w in sim.terminals(d) if w["id"] not in before]
    a, b = new[0]["id"], new[1]["id"]
    sim.command("new-tab", b)
    sim.wait(lambda: len([w for w in sim.terminals(sim.dump()) if w["id"] == b][0]["tabs"]) == 2,
             30, "B's second tab")
    sim.command("desktops", 2)
    sim.command("frame", a, 0.05, 0.10, 0.40, 0.45)
    sim.command("frame", b, 0.50, 0.30, 0.45, 0.50)
    sim.command("assign", a, 1)
    sim.command("assign", b, 0)
    sim.command("switch", 0)
    tabs = {"A": (a, 0), "B0": (b, 0), "B1": (b, 1)}
    for n in range(1, extra + 1):
        known = {w["id"] for w in sim.terminals(sim.dump())}
        sim.command("open-terminal")
        d = sim.wait_for_terminals(len(known) + 1)
        c = [w for w in sim.terminals(d) if w["id"] not in known][0]["id"]
        sim.command("new-tab", c)
        sim.wait(lambda: len([w for w in sim.terminals(sim.dump()) if w["id"] == c][0]["tabs"]) == 2,
                 30, "C%d's second tab" % n)
        tabs["C%d-0" % n] = (c, 0)
        tabs["C%d-1" % n] = (c, 1)
    shells = {}
    for name, (window, tab) in tabs.items():
        marker = "%s-%s" % (tag, name)
        # The shell prints its own pid after the marker: the pid is what a
        # resume has to give back, and the marker finds the window again.
        sim.command("type", window, tab, "echo %s=$$\\r" % marker)
        sim.wait_for_text(window, tab, marker + "=", 60)
    d = sim.dump()
    for name in tabs:
        marker = "%s-%s=" % (tag, name)
        w, index = window_with(d, marker)
        contents = w["tabs"][index]["contents"]
        line = [l for l in contents.splitlines() if l.startswith(marker)][-1]
        shells[name] = (w["id"], index, line[len(marker):].strip())
    return shells, d


def snapshot(dump, shells):
    """What has to come back: per window, its frame, Desktop and tab count."""
    out = {}
    for name, (window_id, tab, pid) in shells.items():
        w = [x for x in Sim.terminals(dump) if x["id"] == window_id][0]
        out[name] = {"frame": w["frame"], "desktop": w["desktop"], "tabs": len(w["tabs"]),
                     "tab": tab, "pid": pid}
    return out


def test_arrangement(sim, f):
    print("arrangement: Save, relaunch, everything back as fresh shells")
    sim.forget_sessions()
    sim.launch()
    shells, d = build_scenario(sim, "ARR")
    want = snapshot(d, shells)
    sim.command("save-arrangement")
    sim.launch()
    sim.enter_workspace()
    try:
        d = sim.wait_for_terminals(2, timeout=60)
    except RuntimeError:
        d = sim.dump()
    terms = sim.terminals(d)
    f.check(len(terms) == 2, "both terminal windows back, and no others (found %d)" % len(terms))
    by_tabs = sorted(terms, key=lambda w: len(w["tabs"]))
    if len(terms) >= 2:
        single, double = by_tabs[0], by_tabs[-1]
        f.check(len(double["tabs"]) == 2, "B has its two tabs (%d)" % len(double["tabs"]))
        f.check(frame_close(single["frame"], want["A"]["frame"]),
                "A where it was: %s vs %s" % (single["frame"], want["A"]["frame"]))
        f.check(frame_close(double["frame"], want["B0"]["frame"]),
                "B where it was: %s vs %s" % (double["frame"], want["B0"]["frame"]))
        f.check(single["desktop"] == want["A"]["desktop"],
                "A on Desktop %d (%d)" % (want["A"]["desktop"] + 1, single["desktop"] + 1))
        f.check(double["desktop"] == want["B0"]["desktop"],
                "B on Desktop %d (%d)" % (want["B0"]["desktop"] + 1, double["desktop"] + 1))
    f.check(d.get("desktopCount", 0) >= 2, "two Desktops (%s)" % d.get("desktopCount"))


def test_suspend(sim, f):
    # Nine sessions: the restore used to publish only eight, and the rest came
    # back as fresh shells under the old scrollback.
    print("suspend: suspend to disk, relaunch, the same live shells back (9 sessions)")
    sim.forget_sessions()
    sim.launch()
    shells, d = build_scenario(sim, "SUS", extra=3)
    want = snapshot(d, shells)
    # The app does not terminate itself (11f181700): a suspend ends on the
    # final screen, and the person closes the app. The hook answers once the
    # suspend has returned; then close it as they would.
    answer = sim.command("suspend-exit", timeout=120)
    f.check(answer.get("rc") == 0, "the suspend saved the session (rc %s)" % answer.get("rc"))
    sim.terminate()
    sim.launch()
    # The launch asks which saved session to resume, then whether to keep the
    # image: the first, then delete it, so the next run starts clean.
    sim.wait(lambda: sim.command("tap", "localhost") is not None, 60, "the resume picker")
    sim.wait(lambda: sim.command("tap", "Resume and Delete") is not None, 30, "the resume choice")
    sim.wait(lambda: sim.dump().get("restored"), 120, "the guest to be resumed")
    sim.enter_workspace()
    try:
        d = sim.wait_for_terminals(2, timeout=90)
    except RuntimeError:
        d = sim.dump()
    f.check(d.get("restored"), "the session was resumed, not booted fresh")
    for name, expect in want.items():
        marker = "SUS-%s=%s" % (name, expect["pid"])
        w, index = window_with(d, marker)
        if not f.check(w is not None, "%s's scrollback came back (%s)" % (name, marker)):
            continue
        f.check(len(w["tabs"]) == expect["tabs"], "%s's window has %d tab(s) (%d)" % (name, expect["tabs"], len(w["tabs"])))
        f.check(frame_close(w["frame"], expect["frame"]), "%s where it was: %s vs %s" % (name, w["frame"], expect["frame"]))
        f.check(w["desktop"] == expect["desktop"], "%s on Desktop %d (%d)" % (name, expect["desktop"] + 1, w["desktop"] + 1))
        # Live, and the same shell: ask it for its pid again.
        probe = "SUS-%s-AFTER=" % name
        sim.command("type", w["id"], index, "echo %s$$\\r" % probe)
        try:
            sim.wait_for_text(w["id"], index, probe, 30)
            contents = [x for x in sim.terminals(sim.dump()) if x["id"] == w["id"]][0]["tabs"][index]["contents"]
            line = [l for l in contents.splitlines() if l.startswith(probe)][-1]
            pid = line[len(probe):].strip()
            f.check(pid == expect["pid"], "%s is the same shell, pid %s (%s)" % (name, expect["pid"], pid))
        except RuntimeError:
            f.check(False, "%s's shell answered after the resume" % name)


def test_gpu(sim, f):
    # The Wayland desktop and GPU programs cannot be saved. Asked, the user may
    # save everything else; the holder keeps running.
    print("gpu: Save Session with a GPU holder -- Cancel, then Save Anyway")
    sim.forget_sessions()
    sim.launch()
    sim.enter_workspace()
    sim.command("open-terminal")
    d = sim.wait_for_terminals(1)
    w = sim.terminals(d)[0]["id"]
    sim.command("type", w, 0, "sleep 600 5<>/dev/dri/renderD128 & echo HOLDER=$!\\r")
    sim.wait_for_text(w, 0, "HOLDER=", 60)
    before = sim.dump()["saves"]
    sim.command("menu-save")
    sim.wait(lambda: sim.command("tap", "Cancel") is not None, 30, "the GPU prompt")
    time.sleep(3)
    f.check(sim.dump()["saves"] == before, "Cancel saved nothing")
    sim.command("menu-save")
    sim.wait(lambda: sim.command("tap", "Save Anyway") is not None, 30, "the GPU prompt again")
    sim.wait(lambda: sim.dump()["saves"] > before, 120, "the save")
    d = sim.dump()
    f.check(d["lastError"] == 0, "Save Anyway saved (%s)" % d.get("lastRefusal"))
    f.check(d["leftOut"] >= 1 and "sleep" in d["leftOutNote"],
            "the holder was left out (%s: %s)" % (d["leftOut"], d["leftOutNote"]))
    sim.command("type", w, 0, "kill -0 %1 && echo STILL-RUNNING\\r")
    try:
        sim.wait_for_text(w, 0, "STILL-RUNNING", 30)
        f.check(True, "the holder is still running after the save")
    except RuntimeError:
        f.check(False, "the holder is still running after the save")


def test_wayland(sim, f):
    # The Wayland Desktop: one Desktop that is Wayland and nothing else, the
    # others as they were. With --wayland-root the session itself is followed
    # too: it has to be the same labwc from start to finish.
    for style in ("Classic", "Modern"):
        print("wayland: a Desktop that is only Wayland, in the %s style" % style)
        sim.forget_sessions()
        sim.defaults("write", "Workspace Style", "-int", str(("Classic", "Modern").index(style)))
        sim.launch()
        sim.enter_workspace()
        sim.command("open-terminal")
        shell = sim.terminals(sim.wait_for_terminals(1))[-1]["id"]
        sim.command("tool", "clock")
        before = sim.dump()
        furniture = ("dockWindow", "modernMenuPip")
        f.check([before[k] for k in furniture] == [style == "Classic", style == "Modern"],
                "the Dock or the menu button, by style")

        def display(d):
            found = [w for w in d["windows"] if w.get("tool") == "display"]
            return found[0] if len(found) == 1 else {}

        def only_wayland(d, what):
            shown = [w.get("tool") or w["kind"] for w in d["windows"] if not w["hidden"]]
            f.check(shown == ["display"] and display(d).get("fillsDesktop") and
                    not any(d[k] for k in furniture + ("dashboardWindow",)),
                    "%s: Wayland and nothing else (%s)" % (what, shown))

        def as_before(d, what, count):
            f.check(d["activeDesktop"] == 0 and all(d[k] == before[k] for k in furniture + ("dashboardWindow",)) and
                    {w["id"] for w in before["windows"] if not w["hidden"]} <= {w["id"] for w in d["windows"] if not w["hidden"]} and
                    display(d).get("hidden", True) and d["desktopCount"] == count,
                    "%s: Desktop 1 as it was" % what)

        def labwc():
            if not sim.wayland:
                return None
            probe = "LABWC-%d=" % sim.seq
            sim.command("type", shell, 0, "echo %s$(pgrep -x labwc | tr '\\\\n' ,)\\r" % probe)
            holder = []

            def answered():
                contents = [w for w in sim.terminals(sim.dump()) if w["id"] == shell][0]["tabs"][0]["contents"]
                holder[:] = [l for l in contents.splitlines() if l.startswith(probe)]
                return holder
            sim.wait(answered, 30, "the terminal to name labwc")
            return holder[-1][len(probe):].strip()

        def same_session(what):
            if session:
                now = labwc()
                f.check(now == session, "%s: labwc %s (%s)" % (what, session, now))

        # A ready file left by the last session would answer for this one.
        if sim.wayland:
            sim.command("type", shell, 0, "rm -f /tmp/ish-display.ready\\r")
        sim.command("wayland-desktop")
        d = sim.dump()
        f.check(d["activeDesktop"] == 1 and d["desktopCount"] == 2, "it is a Desktop of its own, and showing")
        only_wayland(d, "opened")
        session = None
        if sim.wayland:
            # Ready, not merely started: where the GPU will not do (the
            # simulator's), start-wayland.sh tries labwc on it first and then
            # starts it again, so the first labwc is not the session.
            ready = os.path.join(sim.group_dir, "roots", ROOT_NAME + "-wayland", "data", "tmp", "ish-display.ready")
            sim.wait(lambda: os.path.exists(ready), 120, "the Wayland session")
            session = labwc()

        sim.command("switch", 0)
        as_before(sim.dump(), "switched away", 2)
        sim.command("tool", "display")
        only_wayland(sim.dump(), "opening Wayland goes to it")
        sim.command("tool", "clock")
        as_before(sim.dump(), "an applet opened from it", 2)
        sim.command("wayland-desktop")
        sim.command("open-terminal")
        d = sim.dump()
        as_before(d, "a terminal opened from it", 2)
        f.check(len(sim.terminals(d)) == 2 and all(w["desktop"] == 0 for w in sim.terminals(d)),
                "and that terminal is on Desktop 1")
        same_session("the same session throughout")

        # On touch alone the on-screen keyboard comes up, and the menu button,
        # the way out, has to stay above it. Without a session too.
        sim.command("wayland-desktop")
        sim.command("no-hardware-keyboard")
        sim.command("display-menu")
        try:
            sim.command("tap", "Show Keyboard")
        except RuntimeError:  # up already, so the menu has Hide Keyboard
            sim.command("tap", "Cancel")
        time.sleep(2)

        def above_the_keys(what):
            w = display(sim.dump())
            f.check(w["menuButtonBottom"] <= w["keyboardTop"] and w["keyboardTop"] < w["height"] - 100,
                    "the menu button is above the keyboard%s (%s, %s)" %
                    (what, w["menuButtonBottom"], w["keyboardTop"]))
        above_the_keys("")
        # Away and back: iOS 27's keyboard layout guide was 76 points off after it.
        sim.command("display-menu")
        sim.command("tap", "Hide Keyboard")
        time.sleep(2)
        w = display(sim.dump())
        f.check(w["height"] - 40 < w["menuButtonBottom"] <= w["height"],
                "and in the corner without one (%s of %s)" % (w["menuButtonBottom"], w["height"]))
        sim.command("display-menu")
        sim.command("tap", "Show Keyboard")
        time.sleep(2)
        above_the_keys(" when it is back")

        # Full screen and back: the Desktop waits, and takes the session again.
        sim.command("wayland-desktop")
        sim.command("wayland-full-screen")
        time.sleep(3)
        sim.command("display-menu")
        sim.wait(lambda: sim.command("tap", "Open Workspace") is not None, 30, "the full-screen display's menu")
        time.sleep(3)
        d = sim.dump()
        f.check(d["activeDesktop"] == 1 and d["desktopCount"] == 2, "back from full screen to its own Desktop")
        only_wayland(d, "after full screen")
        same_session("and the same session")

        sim.command("wayland-desktop")
        sim.command("wayland-window")
        d = sim.dump()
        w = display(d)
        f.check(d["desktopCount"] == 1 and w and not w["fillsDesktop"] and not w["hidden"] and w["desktop"] == 0,
                "back in a window on Desktop 1, its Desktop gone")
        same_session("with its session")

        sim.command("wayland-desktop")
        d = sim.dump()
        f.check(d["desktopCount"] == 2 and d["activeDesktop"] == 1, "and on its own Desktop again")
        only_wayland(d, "from a window")
        sim.command("save-arrangement")
        sim.command("restore-arrangement")
        only_wayland(sim.dump(), "restored in place")
        same_session("still its session")
        sim.launch()
        sim.enter_workspace()
        sim.wait(lambda: display(sim.dump()), 60, "the Wayland Desktop after a relaunch")
        time.sleep(2)
        d = sim.dump()
        f.check(d["activeDesktop"] == 1 and d["desktopCount"] == 2, "the next launch opens on it")
        only_wayland(d, "after a relaunch")
        sim.command("switch", 0)
        d = sim.dump()
        f.check(all(d[k] == before[k] for k in furniture + ("dashboardWindow",)), "with the Dock or menu button on Desktop 1")
    sim.defaults("delete", "Workspace Style")


def test_cursor(sim, f):
    print("cursor: the theme's color, and Settings' shape, also after a program had its own")
    name = "AOK cursor test"
    themes = os.path.join(sim.data_dir(), "Documents", "themes")
    theme = os.path.join(themes, name + ".json")

    def write_theme(**colors):
        with open(theme + ".new", "w") as out:
            json.dump({"version": 1, "shared": dict({"foregroundColor": "#c0ffee", "backgroundColor": "#101820"}, **colors)}, out)
        os.replace(theme + ".new", theme)

    sim.forget_sessions()
    os.makedirs(themes, exist_ok=True)
    write_theme(cursorColor="#ff8800")
    sim.defaults("write", "ModernTheme", "-string", name)
    sim.defaults("write", "Cursor Style", "-int", "1")
    sim.defaults("write", "Blink Cursor", "-bool", "NO")
    try:
        sim.launch()
        sim.enter_workspace()
        if not sim.terminals(sim.dump()):
            sim.command("open-terminal")
        window = sim.wait_for_terminals(1)["windows"]
        window = next(w["id"] for w in window if w.get("kind") == "terminal")
        sim.command("type", window, 0, "echo rea''dy\\r")
        sim.wait_for_text(window, 0, "ready")
        orange, text, red = "rgb(255, 136, 0)", "rgb(192, 255, 238)", "rgb(255, 0, 0)"

        def shows(color, shape, blink, what):
            want = {"color": color, "shape": shape, "blink": blink}
            seen = {}

            def there():
                seen.update(sim.command("cursor", window, 0)["cursor"])
                seen["color"] = rgb(seen["color"])
                return seen == want
            try:
                sim.wait(there, 15, what)
            except RuntimeError:
                pass
            f.check(seen == want, "%s: %s" % (what, seen))

        def say(sequence):
            sim.command("type", window, 0, "printf '%s'\\r" % sequence.replace("\\", "\\\\"))

        shows(orange, "BEAM", False, "as the theme and Settings say")
        say(r"\033[3 q")
        shows(orange, "UNDERLINE", True, "a program's own shape")
        say(r"\033[0 q")
        shows(orange, "BEAM", False, "the default back")
        say(r"\033[4 q")
        shows(orange, "UNDERLINE", False, "a program's own, steady")
        say(r"\033[ q")
        shows(orange, "BEAM", False, "the default back, with no number")
        say(r"\033[1 q")
        shows(orange, "BLOCK", True, "a blinking block when asked for")
        sim.command("type", window, 0, "echo 2 > /proc/ish/defaults/cursor_style\\r")
        shows(orange, "UNDERLINE", True, "another shape from Settings while one is a program's")
        sim.command("type", window, 0, "echo 9 > /proc/ish/defaults/cursor_style || echo refu''sed\\r")
        sim.wait_for_text(window, 0, "refused")
        sim.command("type", window, 0, "echo 1 > /proc/ish/defaults/color_scheme && echo sch''eme $(cat /proc/ish/defaults/color_scheme)\\r")
        sim.wait_for_text(window, 0, "scheme 1")
        say(r"\033]12;red\007\033[5 q")
        shows(red, "BEAM", True, "a program's own color")
        say(r"\033c")
        shows(orange, "UNDERLINE", False, "after a reset")
        write_theme()
        shows(text, "UNDERLINE", False, "a theme with no color for it: the text's")
    finally:
        sim.terminate()
        for key in ("ModernTheme", "Cursor Style", "Blink Cursor", "Color Scheme"):
            sim.defaults("delete", key)
        if os.path.exists(theme):
            os.unlink(theme)


def rgb(color):
    """hterm keeps a color as it was given, or as rgb() or rgba()."""
    color = color.strip().lower()
    if color.startswith("#") and len(color) == 7:
        return "rgb(%d, %d, %d)" % tuple(int(color[i:i + 2], 16) for i in (1, 3, 5))
    parts = [p.strip() for p in color[color.find("(") + 1:].rstrip(")").split(",")]
    return "rgb(%s)" % ", ".join(parts[:3]) if len(parts) >= 3 else {"red": "rgb(255, 0, 0)"}.get(color, color)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--app", required=True)
    parser.add_argument("--rootfs", default=os.path.join(REPO, "alpine-minirootfs-3.24.2-aarch64.tar.xz"))
    parser.add_argument("--only", choices=("arrangement", "suspend", "gpu", "wayland", "cursor"))
    parser.add_argument("--wayland-root", help="a root with the Wayland desktop installed, for the wayland test; copied")
    parser.add_argument("--keep", action="store_true", help="leave the app running at the end")
    args = parser.parse_args()

    sim = Sim(os.path.abspath(args.app), os.path.abspath(args.rootfs), args.wayland_root)
    sim.ensure_device()
    sim.install()
    f = Failures()
    tests = {"arrangement": test_arrangement, "suspend": test_suspend, "gpu": test_gpu, "wayland": test_wayland,
             "cursor": test_cursor}
    for name, test in tests.items():
        if args.only and args.only != name:
            continue
        try:
            test(sim, f)
        except RuntimeError as error:
            f.check(False, "%s: %s" % (name, error))
    if not args.keep:
        sim.terminate()
    print()
    if f.items:
        print("%d check(s) FAILED" % len(f.items))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
