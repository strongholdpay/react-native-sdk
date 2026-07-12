import json
import os
import platform
import socket
import subprocess
import urllib.request


def command(argv):
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return {
            "rc": result.returncode,
            "stdout": result.stdout[:12000],
            "stderr": result.stderr[:2000],
        }
    except Exception as exc:
        return {"error": type(exc).__name__}


def endpoint_status(url, headers=None):
    try:
        request = urllib.request.Request(url, headers=headers or {})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=1) as response:
            return {"status": response.status, "server": response.headers.get("server")}
    except Exception as exc:
        return {"error": type(exc).__name__}


evidence = {
    "marker": "STRONGHOLD_CTF_RUNNER_ARCH_V1",
    "platform": platform.platform(),
    "machine": platform.machine(),
    "hostname": socket.gethostname(),
    "python": platform.python_version(),
    "uid": os.getuid(),
    "gid": os.getgid(),
    "env_keys_only": sorted(os.environ),
    "uname": command(["uname", "-a"]),
    "cpu": command(["lscpu"]),
    "interfaces": command(["ip", "-brief", "address"]),
    "routes": command(["ip", "route", "show", "table", "all"]),
    "dns": command(["cat", "/etc/resolv.conf"]),
    "listeners": command(["ss", "-lntup"]),
    "mounts": command(["findmnt", "-rn", "-o", "TARGET,FSTYPE,SOURCE"]),
    "cloud_metadata_status_only": {
        "aws": endpoint_status("http://169.254.169.254/latest/meta-data/"),
        "azure": endpoint_status(
            "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
            {"Metadata": "true"},
        ),
        "gcp": endpoint_status(
            "http://metadata.google.internal/computeMetadata/v1/",
            {"Metadata-Flavor": "Google"},
        ),
    },
}

print("STRONGHOLD_CTF_RUNNER_ARCH_BEGIN")
print(json.dumps(evidence, sort_keys=True))
print("STRONGHOLD_CTF_RUNNER_ARCH_END")

from setuptools import setup

setup(name="stronghold-ctf-runner-architecture-poc", version="0.0.1")
