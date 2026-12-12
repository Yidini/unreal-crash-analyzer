"""Summarize Unreal crash contexts locally. No paths or free-form XML text in reports."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from xml.parsers import expat

MAX_BYTES = 4 * 1024 * 1024
RUNTIME = {"CrashType", "ErrorMessage", "PCallStackHash", "PCallStack", "CallStack",
           "Misc.PrimaryGPUBrand", "PlatformName", "PlatformNameIni", "CrashGUID"}
ENGINE = {"RHI.RHIName", "RHI.GPUVendor", "RHI.AdapterName", "GPUCrash.D3DDeviceRemovedReason"}
TYPES = {s.lower(): s for s in ("Crash", "GPUCrash", "Ensure", "Assert", "Hang",
                                  "Stall", "OutOfMemory", "AbnormalShutdown", "VerseRuntimeError")}
REASONS = {0x887A0005: "device_removed", 0x887A0006: "device_hung",
           0x887A0007: "device_reset", 0x887A0020: "driver_internal_error",
           0x887A0001: "invalid_call"}
ERRORS = [
    ("device_hung", "dxgi_error_device_hung"), ("device_reset", "dxgi_error_device_reset"),
    ("driver_internal_error", "dxgi_error_driver_internal_error"),
    ("device_removed", "dxgi_error_device_removed"), ("gpu_memory", "out of video memory"),
    ("memory", "out of memory"), ("access_violation", "access_violation"),
    ("segmentation_fault", "sigsegv"), ("assertion", "assertion failed"),
    ("ensure", "ensure condition failed"), ("timeout", "timeout"),
]
DIMS = ("platform", "gpu_vendor", "rhi")


class Rejected(Exception):
    """Only fixed reason codes may enter the report."""


def parse(data):
    """Read only selected direct children. Reject DTDs before any entity expansion."""
    if len(data) > MAX_BYTES:
        raise Rejected("oversize")
    parser = expat.ParserCreate(namespace_separator="}")
    stack, fields, chunks = [], {}, []
    counts = 0
    field = None

    def start(tag, attrs):
        nonlocal counts, field
        counts += 1
        if counts > 50000 or len(stack) >= 64:
            raise Rejected("complex_xml")
        tag = tag.rsplit("}", 1)[-1]
        stack.append(tag)
        if len(stack) == 1 and tag != "FGenericCrashContext":
            raise Rejected("not_context")
        if len(stack) == 3 and (
            (stack[1] == "RuntimeProperties" and tag in RUNTIME)
            or (stack[1] == "EngineData" and tag in ENGINE)
        ):
            if tag in fields:
                raise Rejected("ambiguous_fields")
            field = tag
            chunks.clear()

    def text(value):
        if field and len(stack) == 3:
            chunks.append(value)

    def end(tag):
        nonlocal field
        if field and len(stack) == 3:
            fields[field] = "".join(chunks).strip()[:32768]
            field = None
        stack.pop()

    def reject_doctype(*args):
        raise Rejected("doctype")

    parser.StartDoctypeDeclHandler = reject_doctype
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = text
    parser.buffer_text = True
    try:
        parser.Parse(data, True)
    except (expat.ExpatError, ValueError, LookupError):
        raise Rejected("malformed_xml") from None
    if not any(fields.get(k) for k in ("CrashType", "ErrorMessage", "PCallStackHash", "PCallStack", "CallStack")):
        raise Rejected("missing_runtime")
    return fields


def reason(fields):
    raw = fields.get("GPUCrash.D3DDeviceRemovedReason", "").lower()
    if re.fullmatch(r"-?[0-9]{1,10}|0x[0-9a-f]{1,8}", raw):
        code = int(raw, 16 if raw.startswith("0x") else 10)
        if code & 0xFFFFFFFF in REASONS:
            return REASONS[code & 0xFFFFFFFF]
    message = fields.get("ErrorMessage", "").lower()
    return next((label for label, token in ERRORS if token in message), "unspecified")


def signature(fields):
    kind = TYPES.get(fields.get("CrashType", "").lower(), "Other")
    issue = reason(fields)
    portable = fields.get("PCallStackHash", "").lower()
    if re.fullmatch(r"[a-f0-9]{16,128}", portable) and portable.strip("0"):
        basis, key = "portable_hash", portable
    else:
        frames = []
        for line in fields.get("CallStack", "").splitlines():
            # Accept a conservative subset of symbolized module!Namespace::Function(...) frames.
            match = re.search(r"!([A-Za-z_~][\w:~<>]{0,190})\s*\(", line, re.ASCII)
            if match:
                frames.append(match[1])
                if len(frames) == 5:
                    break
        basis, key = ("symbols", frames) if frames else ("category", "")
        if not frames:
            offsets = []
            for line in fields.get("PCallStack", "").splitlines():
                match = re.fullmatch(r"([\w.-]+)\s+0x[0-9a-f]{1,16}\s*\+\s*(?:0x)?([0-9a-f]{1,16})",
                                     line.lower().strip(), re.ASCII)
                if match:
                    offsets.append((match[1], int(match[2], 16)))
                    if len(offsets) == 5:
                        break
            if offsets:
                basis, key = "module_offsets", offsets
    payload = json.dumps([1, kind, issue, basis, key], separators=(",", ":"))
    digest = hashlib.sha256(payload.encode()).hexdigest()[:16]
    return digest, kind, issue, basis


def classify(value, rules):
    value = value.lower()
    return next((label for label, tokens in rules if any(t in value for t in tokens)), "Unknown")


def hardware(fields):
    gpu = "Unknown"
    for name in ("RHI.GPUVendor", "RHI.AdapterName", "Misc.PrimaryGPUBrand"):
        gpu = classify(fields.get(name, ""), (
            ("NVIDIA", ("nvidia", "geforce", "quadro")), ("AMD", ("amd", "radeon")),
            ("Intel", ("intel",)), ("Apple", ("apple",)), ("Qualcomm", ("adreno", "qualcomm")),
            ("Arm", ("mali",)), ("Software", ("basic render", "llvmpipe", "swiftshader"))))
        if gpu != "Unknown":
            break
    platform = classify(fields.get("PlatformNameIni") or fields.get("PlatformName", ""), (
        ("Windows", ("windows", "win64", "win32")), ("Linux", ("linux",)),
        ("Android", ("android",)), ("Mac", ("mac",)), ("iOS", ("ios",))))
    rhi = classify(fields.get("RHI.RHIName", ""), (
        ("D3D11", ("d3d11", "directx 11")), ("D3D12", ("d3d12", "directx 12")),
        ("Vulkan", ("vulkan",)), ("Metal", ("metal",)), ("OpenGL", ("opengl",)),
        ("Null", ("nullrhi",))))
    return platform, gpu, rhi


def candidates(root, skipped):
    """Visit only ordinary files. No symlinks or Windows directory junctions."""
    dirs = [root]
    while dirs:
        item = dirs.pop()
        try:
            info = item.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                skipped["link"] += 1
            elif stat.S_ISDIR(info.st_mode):
                with os.scandir(item) as entries:
                    for entry in sorted(entries, key=lambda e: e.name, reverse=True):
                        if entry.name.lower() == "crashcontext.runtime-xml" or entry.is_dir(follow_symlinks=False):
                            dirs.append(Path(entry.path))
            elif stat.S_ISREG(info.st_mode):
                yield item
            else:
                skipped["special_file"] += 1
        except OSError:
            skipped["unreadable"] += 1


def breakdown(counts):
    return {name: dict(sorted(c.items(), key=lambda pair: (-pair[1], pair[0])))
            for name, c in zip(DIMS, counts)}


def analyze(root, min_count=1):
    skipped, counts, seen = Counter(), Counter(), set()
    devices = defaultdict(lambda: [Counter() for _ in DIMS])
    totals = [Counter() for _ in DIMS]
    duplicates = 0
    for path in candidates(root, skipped):
        try:
            with path.open("rb") as stream:
                fields = parse(stream.read(MAX_BYTES + 1))
        except Rejected as err:
            skipped[str(err)] += 1
            continue
        except OSError:
            skipped["unreadable"] += 1
            continue
        guid = fields.get("CrashGUID", "").lower()
        if guid:
            token = hashlib.sha256(guid.encode()).digest()
            if token in seen:
                duplicates += 1
                continue
            seen.add(token)
        key = signature(fields)
        counts[key] += 1
        for label, total, group in zip(hardware(fields), totals, devices[key]):
            total[label] += 1
            group[label] += 1
    groups = []
    for key in sorted(counts, key=lambda k: (-counts[k], k)):
        if counts[key] >= min_count:
            digest, kind, issue, basis = key
            groups.append(dict(id=digest, type=kind, reason=issue, basis=basis,
                               count=counts[key], hardware=breakdown(devices[key])))
    return dict(schema=1, reports=sum(counts.values()), duplicates=duplicates,
                skipped=dict(sorted(skipped.items())), signatures=len(counts),
                hardware=breakdown(totals), groups=groups)


def render(report):
    def details(stats):
        return " | ".join(f"{name} " + ", ".join(f"{k}={v}" for k, v in histogram.items())
                          for name, histogram in stats.items())

    skipped = report["skipped"]
    print(f"Reports {report['reports']}  Signatures {report['signatures']}  "
          f"Duplicates {report['duplicates']}  Skipped {sum(skipped.values())}")
    if skipped:
        print("Skipped by reason  " + ", ".join(f"{k}={v}" for k, v in skipped.items()))
    if report["reports"]:
        print(details(report["hardware"]))
    for group in report["groups"]:
        print(f"{group['count']:>5}  {group['id']}  {group['type']}  {group['reason']}  [{group['basis']}]")
        print("       " + details(group["hardware"]))


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes unknown arguments, which can include private paths.
        self.exit(2, "Invalid arguments. See --help for usage.\n")


def main(argv=None):
    parser = Parser(prog="crash_analyzer.py", description=__doc__)
    parser.add_argument("input", type=Path, help="one report or directory to search recursively")
    parser.add_argument("--min-count", type=int, default=1, help="show groups with at least this many reports")
    parser.add_argument("--json", action="store_true", help="emit one JSON document")
    parser.add_argument("--strict", action="store_true", help="return 1 if entries were skipped")
    args = parser.parse_args(argv)
    if args.min_count < 1:
        parser.error("invalid minimum")
    report = analyze(args.input, args.min_count)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        render(report)
    return int(not report["reports"] or (args.strict and bool(report["skipped"])))


if __name__ == "__main__":
    sys.exit(main())
