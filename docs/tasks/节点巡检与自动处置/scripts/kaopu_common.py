#!/usr/bin/env python3
"""Shared helpers for Kaopu 60-node patrol, verification, IP rotation, and EIP audit.
Self-contained inside docs/tasks/节点巡检与自动处置/ — zero legacy scratch deps,
zero hardcoded credentials (credentials load from local config/ by default).
"""
import base64
import datetime
import hashlib
import hmac
import json
import os
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TASK_DIR = os.path.dirname(SCRIPT_DIR)
STATE_DIR = os.environ.get("KAOPU_STATE_DIR", os.path.join(TASK_DIR, "state"))
LOCAL_CONFIG_DIR = os.environ.get("KAOPU_CONFIG_DIR", os.path.join(TASK_DIR, "config"))
HOME_CONFIG_DIR = os.path.expanduser("~/.config/kaopu-60-monitor")
BI_PWD_CANDIDATES = (
    os.path.join(LOCAL_CONFIG_DIR, "bi_mysql_pwd"),
    os.path.join(HOME_CONFIG_DIR, "bi_mysql_pwd"),
)
KAOPU_ENV_CANDIDATES = (
    os.path.join(LOCAL_CONFIG_DIR, "kaopu.env"),
    os.path.join(HOME_CONFIG_DIR, "kaopu.env"),
)
GLOBALPING_TOKEN_CANDIDATES = (
    os.path.join(LOCAL_CONFIG_DIR, "globalping_token"),
    os.path.join(HOME_CONFIG_DIR, "globalping_token"),
)

BASTION_HOST = os.environ.get("KAOPU_BASTION", "root@47.77.226.229")
BI_DB_HOST = os.environ.get("KAOPU_BI_HOST", "172.31.29.125")
BI_DB_PORT = os.environ.get("KAOPU_BI_PORT", "4000")
BI_DB_USER = os.environ.get("KAOPU_BI_USER", "zhengyu")
BI_DB_NAME = os.environ.get("KAOPU_BI_DB", "upn_turbo")

ENDPOINT = "https://openapi.kaopucloud.com/"
REGION = "ger-frankfurt-1"
BWP_ID = "bwp-zt001s1gkfqe"
BWP_MBPS = 3000
ALLOC_MBPS = 300

REGIONS = ("ger-frankfurt-1", "fr-marseille-1")
REGION_BWP = {
    "ger-frankfurt-1": "bwp-zt001s1gkfqe",
    "fr-marseille-1": "bwp-bq001s1ib5k3",
}
# Expected cloud/local EIP invariants per region: (total_bound, main, secondary)
REGION_EXPECTED = {
    "ger-frankfurt-1": (82, 80, 2),
    "fr-marseille-1": (41, 41, 0),
}

FRA_ACTIVE_SUBNET_FILES = (
    "allocated_109_64_216.json",
    "allocated_79_183_217.json",
    "allocated_135_126_49.json",
    "allocated_130_78_24.json",
    "allocated_45_149_27.json",
)
MRS_ACTIVE_SUBNET_FILES = (
    "allocated_109_64_204.json",
    "allocated_38_54_123.json",
    "allocated_38_60_166.json",
    "allocated_204_3_206.json",
    "allocated_38_60_185.json",
)
ACTIVE_SUBNET_FILES = FRA_ACTIVE_SUBNET_FILES + MRS_ACTIVE_SUBNET_FILES

IOS_PRODS = {
    "Q1vjwHsGe7IxKTjg",
    "IxV0kxJaQ770hWKB",
    "6Szq9lHtXxZFKoE8",
    "p9RJPeejTqffSrmk",
    "yW3pm8ze4eIET9kV",
}
AND_PRODS = {"z1Zwtyzhg6GckCGU"}


def cst_now():
    return datetime.datetime.now(
        datetime.timezone(datetime.timedelta(hours=8))
    ).strftime("%Y-%m-%d %H:%M:%S CST")


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ip_sort_key(ip):
    return tuple(int(x) for x in ip.split("."))


def idle(pending):
    return (pending or "") in ("", "NONE")


def atomic_write_json(path, obj):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".kaopu-state-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_bi_password():
    env_pwd = os.environ.get("KAOPU_BI_MYSQL_PWD", "").strip()
    if env_pwd:
        return env_pwd
    for path in BI_PWD_CANDIDATES:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                val = f.read().strip()
            if val:
                return val
    raise RuntimeError(
        f"BI MySQL password not configured: checked {', '.join(BI_PWD_CANDIDATES)}"
    )


def load_globalping_token():
    env_tok = os.environ.get("GLOBALPING_TOKEN", "").strip()
    if env_tok:
        return env_tok
    for path in GLOBALPING_TOKEN_CANDIDATES:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                val = f.read().strip()
            if val:
                return val
    return ""


def load_env_file(path):
    env = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k.startswith("export "):
                k = k[7:].strip()
            env[k] = v
    return env


def load_kaopu_credentials():
    ak = os.environ.get("KAOPU_ACCESS_KEY_ID", "").strip()
    sk = os.environ.get("KAOPU_ACCESS_KEY_SECRET", "").strip()
    if ak and sk:
        return ak, sk
    for path in KAOPU_ENV_CANDIDATES:
        if os.path.exists(path):
            env = load_env_file(path)
            ak = ak or env.get("KAOPU_ACCESS_KEY_ID", "").strip()
            sk = sk or env.get("KAOPU_ACCESS_KEY_SECRET", "").strip()
            if ak and sk:
                return ak, sk
    raise RuntimeError(
        f"Kaopu AK/SK not configured: checked {', '.join(KAOPU_ENV_CANDIDATES)}"
    )


def run_bastion_bi_script(body_py, timeout=75, retries=4, expect_substr=""):
    """Run a remote python snippet on the bastion with MYSQL_PWD injected via base64 over stdin."""
    pwd_b64 = base64.b64encode(load_bi_password().encode("utf-8")).decode("ascii")
    preamble = (
        "import base64, json, os, subprocess, time\n"
        "env = os.environ.copy()\n"
        f"env['MYSQL_PWD'] = base64.b64decode({pwd_b64!r}).decode('utf-8')\n"
        "def q(sql):\n"
        f"    p = subprocess.run(['mysql', '-h', {BI_DB_HOST!r}, '-P', {BI_DB_PORT!r}, '-u', {BI_DB_USER!r}, {BI_DB_NAME!r}, '-N', '-B'],\n"
        "                       input=sql, text=True, capture_output=True, env=env, timeout=45)\n"
        "    if p.returncode != 0:\n"
        "        raise RuntimeError(p.stderr.strip())\n"
        "    return [l.split('\\t') for l in p.stdout.splitlines() if l.strip()]\n"
        "def q_raw(sql):\n"
        f"    p = subprocess.run(['mysql', '-h', {BI_DB_HOST!r}, '-P', {BI_DB_PORT!r}, '-u', {BI_DB_USER!r}, {BI_DB_NAME!r}, '-N', '-B'],\n"
        "                       input=sql, text=True, capture_output=True, env=env, timeout=45)\n"
        "    if p.returncode != 0:\n"
        "        raise RuntimeError(p.stderr.strip())\n"
        "    return p.stdout\n"
    )
    remote = preamble + "\n" + body_py
    last_err = ""
    for attempt in range(retries):
        try:
            p = subprocess.run(
                [
                    "ssh",
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=10",
                    "-o", "ServerAliveInterval=5",
                    BASTION_HOST,
                    "python3 -",
                ],
                input=remote,
                text=True,
                capture_output=True,
                timeout=timeout,
            )
            if p.returncode == 0 and (not expect_substr or expect_substr in p.stdout):
                return p.stdout
            last_err = (p.stderr or p.stdout).strip()
        except Exception as e:
            last_err = str(e)
        if attempt < retries - 1:
            time.sleep(2)
    raise RuntimeError(f"Bastion BI query failed after {retries} attempts: {last_err}")


def iter_registry_files(active_only=False):
    if active_only:
        for fn in ACTIVE_SUBNET_FILES:
            p = os.path.join(STATE_DIR, fn)
            if os.path.exists(p):
                yield fn, p
        return
    if not os.path.isdir(STATE_DIR):
        return
    for fn in sorted(os.listdir(STATE_DIR)):
        if fn.startswith("allocated_") and fn.endswith(".json"):
            yield fn, os.path.join(STATE_DIR, fn)


def load_active_allocations(active_only=False):
    """Return list of (subnet_cidr, allocation_dict) across state/allocated_*.json."""
    items = []
    for _fn, path in iter_registry_files(active_only=active_only):
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        cidr = d.get("cidr", "")
        reg_region = d.get("region_code") or REGION
        for a in d.get("active_allocations", []):
            a.setdefault("region_code", reg_region)
            items.append((cidr, a))
    return items


class ApiError(Exception):
    def __init__(self, action, status, code, msg, request_id):
        super().__init__(f"{action} (HTTP {status}, code={code!r}, request_id={request_id!r}): {msg}")
        self.action = action
        self.status = status
        self.code = code
        self.msg = msg
        self.request_id = request_id

    def transient(self):
        return self.status in (408, 429) or self.status >= 500 or (
            self.code == "" and "invalid JSON" in self.msg
        )


class KaopuClient:
    def __init__(self, ak=None, sk=None, max_retries=15):
        if not ak or not sk:
            ak, sk = load_kaopu_credentials()
        self.ak = ak
        self.sk = sk
        self.max_retries = max_retries

    def _raw_call(self, action, extra=None, timeout=60):
        p = {
            "Action": action,
            "AccessKeyId": self.ak,
            "Format": "JSON",
            "SignatureMethod": "HMAC-SHA1",
            "SignatureVersion": "1.0",
            "SignatureNonce": str(uuid.uuid4()),
            "Timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "Version": "2014-05-26",
        }
        if extra:
            p.update({k: str(v) for k, v in extra.items()})
        q = urllib.parse.urlencode(sorted(p.items()), quote_via=urllib.parse.quote)
        s = "GET&%2F&" + urllib.parse.quote(q, safe="")
        sig = base64.b64encode(
            hmac.new((self.sk + "&").encode(), s.encode(), hashlib.sha1).digest()
        ).decode()
        url = ENDPOINT + "?" + q + "&Signature=" + urllib.parse.quote(sig, safe="")
        req = urllib.request.Request(url, headers={"Connection": "close"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                status = r.status
                body = r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            status = e.code
            body = e.read().decode("utf-8", "replace")
        try:
            data = json.loads(body)
        except Exception as exc:
            raise ApiError(action, status, "", f"invalid JSON: {exc}", "")
        code = data.get("Code") or ""
        msg = data.get("ErrMsg") or ""
        req_id = data.get("RequestId") or ""
        ok = data.get("Success")
        if status != 200 or code or msg or (ok is False):
            raise ApiError(action, status, code, msg, req_id)
        return data

    def call(self, action, params=None, timeout=60):
        for i in range(self.max_retries):
            try:
                return self._raw_call(action, params, timeout=timeout)
            except ApiError as ae:
                if ae.transient() and i < self.max_retries - 1:
                    print(f"  [api-transient-retry {i+1}/{self.max_retries}] {action}: HTTP {ae.status}", flush=True)
                    time.sleep(min(1.5 * (i + 1), 6))
                    continue
                raise
            except Exception as e:
                if i < self.max_retries - 1:
                    print(f"  [net-retry {i+1}/{self.max_retries}] {action}: {e}", flush=True)
                    time.sleep(min(2 * (i + 1), 6))
                    continue
                raise

    def describe_eip(self, eip_id):
        return self.call("DescribeEip", {"EipUUID": eip_id})["EipInfo"]

    def describe_bwp(self, bwp_id=BWP_ID):
        return self.call("DescribeBandwidthPackage", {"BwpUUID": bwp_id})["BandwidthPackageInfo"]

    def list_all_eips(self, region=REGION):
        eips = []
        for page in range(1, 10):
            res = self.call(
                "DescribeEips",
                {"RegionCode": region, "PageNumber": page, "PageSize": 50},
                timeout=45,
            )
            batch = res.get("Items") or []
            eips.extend(batch)
            if len(batch) < 50:
                break
        return eips

    def list_all_eips_all_regions(self, regions=REGIONS):
        by_region = {}
        all_eips = []
        for reg in regions:
            batch = self.list_all_eips(region=reg)
            by_region[reg] = batch
            all_eips.extend(batch)
        return by_region, all_eips


def wait_until(desc, fn, timeout=180, interval=2):
    """Poll fn() until it returns a non-None truthy value (never treat False as ready)."""
    deadline = time.monotonic() + timeout
    last_err = None
    while time.monotonic() < deadline:
        try:
            res = fn()
            if res is not None and res is not False:
                return res
            last_err = None
        except ApiError as e:
            if not e.transient():
                raise
            last_err = e
        except Exception as e:
            last_err = e
        time.sleep(interval)
    raise RuntimeError(f"timeout waiting for {desc}; last_err={last_err}")


def bwp_entry(bwp, eip_id):
    for m in bwp.get("BwpIpInfoList") or []:
        if m.get("EipUUID") == eip_id:
            return m
    return None
