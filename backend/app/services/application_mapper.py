import psutil
import os


def classify_process(pid):

    try:
        process = psutil.Process(pid)

        process_name = process.name()
        executable = process.exe()
        command_line = " ".join(process.cmdline())

        details = f"{executable} {command_line}".lower()

        # 1. Visual Studio Code
        if (
            "visual studio code.app" in details
            or "application support/code" in details
        ):
            return {
                "application": "Visual Studio Code",
                "process_name": process_name,
                "pid": pid,
                "confidence": "high"
            }

        # 2. Safari
        if (
            "/safari.app/" in details
            or "com.apple.safari.searchhelper" in details
            or "safarilaunchagent" in details
            or "safari.sandboxbroker" in details
        ):
            return {
                "application": "Safari",
                "process_name": process_name,
                "pid": pid,
                "confidence": "high"
            }

        # 3. Blender
        if (
            "/blender.app/contents/macos/blender" in details
        ):
            return {
                "application": "Blender",
                "process_name": process_name,
                "pid": pid,
                "confidence": "high"
            }

        # 4. R
        if (
            "/r.framework/" in details
            or os.path.basename(executable) == "R"
        ):
            return {
                "application": "R",
                "process_name": process_name,
                "pid": pid,
                "confidence": "high"
            }

        # 5. Apple system services
        if (
            executable.startswith("/System/Library/")
            or executable.startswith("/usr/libexec/")
        ):
            return {
                "application": "System Services",
                "process_name": process_name,
                "pid": pid,
                "confidence": "medium"
            }

        # 6. Unknown processes
        return {
            "application": "Other / Unattributed",
            "process_name": process_name,
            "pid": pid,
            "confidence": "low"
        }

    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):

        return None