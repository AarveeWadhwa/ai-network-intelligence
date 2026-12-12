#!/bin/sh
# Linux container shim for macOS `nettop`.
# The existing ProcessNetworkMonitor launches `nettop` at start-up and would crash the service on Linux.
# This shim keeps the process alive and emits nothing, so system-level metrics, anomaly detection,
# reports and the agent all work; per-application attribution (a macOS-only feature) stays empty.
exec sleep 2147483647
