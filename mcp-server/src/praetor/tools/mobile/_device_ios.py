"""IOSBackend — iOS device control via go-ios + libimobiledevice + WDA.

Split from `_device.py` for readability. The backend lives in its own file
because the iOS command surface (go-ios CLI, idevice tooling, WDA REST) is
large and evolves independently of the Android side. `_device.py` exposes
this class and the WDA bootstrap helper via a re-export, so existing imports
(`from ._device import IOSBackend`) keep working.
"""

from __future__ import annotations

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from dataclasses import dataclass

from ._device import (
    Device,
    DeviceError,
    _Backend,
    _parse_idb_apps,
    _parse_ideviceinfo,
    _parse_ideviceinstaller_list,
    _parse_ios_apps,
    _parse_ios_info,
)
from . import _device as _d  # for module-attribute access of _check_tool / _run_cmd /
                               # _find_tool so tests that mock.patch.object(_device, ...)
                               # catch calls from inside this module.

async def _wda_ensure(dev) -> "object":
    """Lazily import _wda (avoids a module-load cycle: _wda imports DeviceError
    from this module) and return a live WdaClient for `dev`."""
    from . import _wda
    return await _wda.ensure_session(dev)


def backend_for(dev: Device) -> AndroidBackend | IOSBackend:
    return IOSBackend() if dev.platform == "ios" else AndroidBackend()

class IOSBackend(_Backend):
    """iOS control over go-ios (`ios` CLI, cross-platform, Rust/Go — installs
    as `ios` per setup Task 1's symlink) + libimobiledevice, so iOS works on
    Linux (no Mac / idb required). Falls back to Facebook idb only when
    go-ios is absent and idb happens to be installed. UI methods
    (tap/swipe/input_text/key/ui_dump_raw) are WebDriverAgent's job — Task 5,
    not reimplemented here.

    UI methods (tap/swipe/input_text/key/ui_dump_raw) drive the device via
    WebDriverAgent, started + port-forwarded by go-ios (see `_wda.py`).

    NOTE: `ios list` (no `--json` — invalid on this go-ios version), `ios
    info --udid`, and `ios apps --udid` are confirmed against a real
    jailbroken device (iOS 16.7.12): all three print their JSON on stdout,
    with only a harmless WARN on stderr for `info`/`apps`. `ios screenshot`
    is confirmed to fail without the Developer Disk Image mounted (see
    `_mount_ddi`). Remaining subcommand flags/output shapes (`ios afc`,
    `ios runwda`, `ios forward`, `ios image auto`) are still reasoned from
    go-ios's documented CLI surface, not captured from this device —
    calibrate further before trusting exact WDA startup flags.
    """

    platform = "ios"
    tool = "ios"

    def _target_flag(self, dev: Device) -> list[str]:
        return ["--udid", dev.id] if dev.id else []

    async def _ios(self, dev, args, timeout=60):
        cmd = ["ios", *args, *self._target_flag(dev)]
        return await _d._run_cmd(cmd, timeout=timeout, bypass_proxy=True)

    async def _idb(self, dev, args, timeout=60):
        cmd = ["idb", *args, *self._target_flag(dev)]
        return await _d._run_cmd(cmd, timeout=timeout, bypass_proxy=True)

    async def _libimd(self, binary, dev, args, timeout=60):
        """Run a libimobiledevice CLI tool (`-u <udid>`, not go-ios's `--udid`)."""
        cmd = [binary, *(["-u", dev.id] if dev.id else []), *args]
        return await _d._run_cmd(cmd, timeout=timeout, bypass_proxy=True)

    _WDA_KEY_MAP = {"HOME": "home"}  # WDA exposes no generic keycode injection (unlike adb's
    # `input keyevent`) -- only a handful of hardware actions. See WdaClient.home() NOTE.

    async def ui_dump_raw(self, dev):
        client = await _wda_ensure(dev)
        return await asyncio.to_thread(client.source)

    async def tap(self, dev, x, y):
        client = await _wda_ensure(dev)
        await asyncio.to_thread(client.tap, x, y)

    async def swipe(self, dev, x1, y1, x2, y2, duration_ms):
        client = await _wda_ensure(dev)
        await asyncio.to_thread(client.swipe, x1, y1, x2, y2, duration_ms / 1000)

    async def input_text(self, dev, text):
        client = await _wda_ensure(dev)
        await asyncio.to_thread(client.type_text, text)

    async def key(self, dev, key):
        action = self._WDA_KEY_MAP.get(key.strip().upper())
        if not action:
            raise DeviceError(f"iOS key {key!r} not mapped to a WDA action "
                              f"(supported: {', '.join(self._WDA_KEY_MAP)})")
        client = await _wda_ensure(dev)
        await asyncio.to_thread(getattr(client, action))

    async def open_url(self, dev, url) -> None:
        """Open a URL on-device via WebDriverAgent. Used by the proxy canary
        (mobile_proxy_status(canary=True)) to fire one request FROM the device.
        _wda_ensure raises DeviceError when go-ios/WDA is unavailable, which
        the caller (_run_canary) already catches for a clean degrade."""
        client = await _wda_ensure(dev)
        await asyncio.to_thread(client.open_url, url)

    def _ddi_basedir(self) -> str:
        """Cache dir for go-ios's auto-downloaded Developer Disk Image."""
        return os.path.join(tempfile.gettempdir(), "praetor-ios-ddi")

    async def _mount_ddi(self, dev) -> bool:
        """Best-effort mount of the Developer Disk Image via go-ios's
        `image auto` (auto-downloads + mounts the DDI matching the device's
        iOS version). Real device (iOS 16.7.12, jailbroken) confirms
        `ios screenshot` fails with "Could not start screenshotr service /
        mount the Developer disk image" until this is done.

        NOTE: exact `ios image auto` flags are calibration-reasoned from
        go-ios's documented CLI surface, not pinned from a captured device
        transcript. Any failure here (missing subcommand, network fetch
        failure, already-mounted error) is swallowed -- the caller treats
        it as "DDI not mounted" and falls through to the next screenshot
        tool rather than crashing on a best-effort step."""
        try:
            _o, _err, rc = await self._ios(dev, ["image", "auto", "--basedir", self._ddi_basedir()])
            return rc == 0
        except Exception:
            return False

    async def screenshot(self, dev, out_path):
        if _d._check_tool("ios"):
            _o, err, rc = await self._ios(dev, ["screenshot", "--output", str(out_path)])
            if rc != 0:
                await self._mount_ddi(dev)
                _o, err, rc = await self._ios(dev, ["screenshot", "--output", str(out_path)])
            if rc == 0:
                return
        if _d._check_tool("idevicescreenshot"):
            _o, err, rc = await self._libimd("idevicescreenshot", dev, [str(out_path)])
            if rc == 0:
                return
        if _d._check_tool("idb"):
            _o, err, rc = await self._idb(dev, ["screenshot", str(out_path)])
            if rc == 0:
                return
        raise DeviceError(
            "iOS screenshot failed on every available tool — jailbroken devices "
            "often need the Developer Disk Image mounted (attempted `ios image "
            "auto`) or a signed WebDriverAgent; install go-ios (`ios`) or "
            "libimobiledevice's idevicescreenshot")

    async def device_info(self, dev):
        # Never raises: discovery already gave us dev.model/dev.os_version,
        # so a missing/failing tool just skips enrichment rather than failing.
        if _d._check_tool("ios"):
            out, _err, rc = await self._ios(dev, ["info"])
            if rc == 0:
                info = _parse_ios_info(out)
                if info:
                    return {"model": info.get("DeviceName") or info.get("ProductType") or dev.model,
                            "os_version": info.get("ProductVersion") or dev.os_version,
                            "rooted_hint": None}
        if _d._check_tool("ideviceinfo"):
            out, _err, rc = await self._libimd("ideviceinfo", dev, [])
            if rc == 0:
                info = _parse_ideviceinfo(out)
                if info:
                    return {"model": info.get("DeviceName") or info.get("ProductType") or dev.model,
                            "os_version": info.get("ProductVersion") or dev.os_version,
                            "rooted_hint": None}
        return {"model": dev.model, "os_version": dev.os_version, "rooted_hint": None}

    async def app_list(self, dev, third_party_only):
        if _d._check_tool("ios"):
            out, err, rc = await self._ios(dev, ["apps"])
            if rc != 0:
                raise DeviceError(f"ios apps failed: {err.strip()}")
            return _parse_ios_apps(out, third_party_only)
        if _d._check_tool("ideviceinstaller"):
            args = ["-l"] + (["-o", "list_user"] if third_party_only else [])
            out, err, rc = await self._libimd("ideviceinstaller", dev, args)
            if rc != 0:
                raise DeviceError(f"ideviceinstaller failed: {err.strip()}")
            return _parse_ideviceinstaller_list(out)
        if _d._check_tool("idb"):
            out, _err, rc = await self._idb(dev, ["list-apps", "--json"])
            return _parse_idb_apps(out, third_party_only)
        raise DeviceError("no iOS app-list tool found — install go-ios (`ios`) "
                          "or libimobiledevice's ideviceinstaller")

    async def app_control(self, dev, action, package):
        if action not in ("start", "stop", "info"):
            raise DeviceError(f"action {action!r} unsupported on iOS (start|stop|info)")
        if _d._check_tool("ios"):
            if action == "start":
                out, err, rc = await self._ios(dev, ["launch", package])
            elif action == "stop":
                out, err, rc = await self._ios(dev, ["kill", package])
            else:
                out, err, rc = await self._ios(dev, ["apps"])
            if rc != 0:
                raise DeviceError(f"ios {action} failed: {err.strip()}")
            return out
        if _d._check_tool("idb"):
            if action == "start":
                out, err, rc = await self._idb(dev, ["launch", package])
            elif action == "stop":
                out, err, rc = await self._idb(dev, ["terminate", package])
            else:
                out, err, rc = await self._idb(dev, ["list-apps", "--json"])
            if rc != 0:
                raise DeviceError(f"idb {action} failed: {err.strip()}")
            return out
        raise DeviceError("no iOS app-control tool found — install go-ios (`ios`) or idb")

    async def deeplink(self, dev, uri, package):
        # go-ios has no "open arbitrary URL" primitive; idb (SpringBoard-backed)
        # does. Prefer idb for a real deep-link open, else launch the owning
        # app by bundle id via go-ios (not a true URI open), else point at WDA.
        if _d._check_tool("idb"):
            out, err, rc = await self._idb(dev, ["open", uri])
            if rc != 0:
                raise DeviceError(f"idb open failed: {err.strip()}")
            return out
        if _d._check_tool("ios"):
            if not package:
                raise DeviceError("go-ios cannot open an arbitrary URI without a bundle id — "
                                  "pass package=<bundle_id> to launch the app, or install idb "
                                  "for a real deep-link open")
            out, err, rc = await self._ios(dev, ["launch", package])
            if rc != 0:
                raise DeviceError(f"ios launch failed: {err.strip()}")
            return out
        raise DeviceError("no iOS deep-link tool found — install go-ios (`ios`) or idb")

    _LOG_CAPTURE_SECS = 8  # NOTE: go-ios/idevicesyslog stream forever; `timeout`
    # (coreutils) bounds the capture window. Ceiling: fixed window, not a
    # line-count tail like adb logcat -t. Upgrade path: stream + stop at N lines.

    async def logs(self, dev, filter_expr, lines):
        if _d._check_tool("ios"):
            cmd = ["timeout", str(self._LOG_CAPTURE_SECS), "ios", "syslog", *self._target_flag(dev)]
            out, err, rc = await _d._run_cmd(cmd, timeout=self._LOG_CAPTURE_SECS + 10, bypass_proxy=True)
            if rc not in (0, 124):
                raise DeviceError(f"ios syslog failed: {err.strip()}")
        elif _d._check_tool("idevicesyslog"):
            cmd = ["timeout", str(self._LOG_CAPTURE_SECS), "idevicesyslog",
                  *(["-u", dev.id] if dev.id else [])]
            out, err, rc = await _d._run_cmd(cmd, timeout=self._LOG_CAPTURE_SECS + 10, bypass_proxy=True)
            if rc not in (0, 124):
                raise DeviceError(f"idevicesyslog failed: {err.strip()}")
        elif _d._check_tool("idb"):
            out, _err, _rc = await self._idb(dev, ["log", "--", "show", "--last", "5m"], timeout=30)
        else:
            raise DeviceError("no iOS log tool found — install go-ios (`ios`) "
                              "or libimobiledevice's idevicesyslog")
        rows = out.splitlines()
        if filter_expr:
            rows = [l for l in rows if filter_expr in l]
        tail = rows[-lines:] if lines else rows
        return "\n".join(tail)

    async def pull(self, dev, remote, out_path, package=""):
        if not package:
            raise DeviceError("iOS pull needs package=<bundle_id> (app-sandbox file access)")
        if _d._check_tool("ios"):
            _o, err, rc = await self._ios(dev, ["afc", "pull", "--container", package,
                                                remote, str(out_path)], timeout=120)
            if rc != 0:
                raise DeviceError(f"ios afc pull failed: {err.strip()}")
            return
        if _d._check_tool("idb"):
            _o, err, rc = await self._idb(dev, ["file", "pull", "--bundle-id", package,
                                                remote, str(out_path)], timeout=120)
            if rc != 0:
                raise DeviceError(f"idb file pull failed: {err.strip()}")
            return
        raise DeviceError("no iOS file-pull tool found — install go-ios (`ios`) or idb")

    async def shell(self, dev, command):
        raise DeviceError("iOS has no adb-style shell — use mobile_frida_run for "
                          "on-device runtime ops")


