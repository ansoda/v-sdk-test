#!/usr/bin/env python3
"""Parse a monitor_full_round.sh log against state/patrol_state.json to compute exact deltas,
single-direction 30 Mbps RU<->DE private-link bandwidth, Kaopu Plan B uptime & deltas,
and Yandex 7-node zero-regression checks. Optionally atomically updates state/patrol_state.json.
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TASK_DIR = os.path.dirname(SCRIPT_DIR)
STATE_FILE = os.path.join(TASK_DIR, "state", "patrol_state.json")


def atomic_write_json(path, data):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def parse_log(text):
    res = {
        "start_utc": None,
        "end_utc": None,
        "end_epoch": None,
        "phase2_nodes": {},
        "phase2_ts": {},
        "finedaily_game_ru_reqs": None,
        "missing_phase2": [],
    }
    m = re.search(r"FULL \d+-NODE ROUND \| Local: .*? \| UTC: (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC)", text)
    if m:
        res["start_utc"] = m.group(1)
    m = re.search(r"ROUND_END \| UTC: (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC) \| EPOCH: (\d+)", text)
    if m:
        res["end_utc"] = m.group(1)
        res["end_epoch"] = int(m.group(2))

    # Extract finedaily real QPS source from game-ru hosts dict
    m_ru = re.search(r"=== \[game-ru\].*?(?==== \[|$)", text, re.S)
    if m_ru:
        m_fd = re.search(r"'finedaily\.click':\s*(\d+)", m_ru.group(0))
        if m_fd:
            res["finedaily_game_ru_reqs"] = int(m_fd.group(1))

    # Extract Phase 2 zstd_18089 JSON blocks per node
    snap_idx = text.find("=== ZSTD TUNNELS + DISK & LOG SIZE SNAPSHOT")
    if snap_idx != -1:
        snap = text[snap_idx:]
        cur_node = None
        for line in snap.splitlines():
            m_node = re.match(r"^(\d{2}_\S+)\s+", line)
            if m_node:
                cur_node = m_node.group(1)
                continue
            if cur_node and "zstd_18089" in line and "{" in line:
                m_ts = re.search(r"\bts=(\d+)\b", line)
                if m_ts:
                    res["phase2_ts"][cur_node] = int(m_ts.group(1))
                jstart = line.find("{")
                try:
                    res["phase2_nodes"][cur_node] = json.loads(line[jstart:])
                except Exception:
                    pass

    expected = [
        "01_game-ru", "02_game-de", "03_dramacloud.click", "04_finedaily.click",
        "05_tech52.org", "06_finefuzzy.click", "07_basearena.click",
        "08_mphmedia.pro", "09_dramamore.click",
        "10_eastframe.click", "11_fastspeed.click",
    ]
    res["missing_phase2"] = [n for n in expected if n not in res["phase2_nodes"]]
    return res


def main():
    ap = argparse.ArgumentParser(description="Compute exact deltas from monitor_full_round.sh output.")
    ap.add_argument("log_file", help="Path to last_round_<N>.log")
    ap.add_argument("--round", type=int, default=0, help="Explicit round number (defaults to state.last_round + 1)")
    ap.add_argument("--update-state", action="store_true", help="Atomically update state/patrol_state.json")
    args = ap.parse_args()

    with open(args.log_file, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()

    prev = {}
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            prev = json.load(f)

    parsed = parse_log(text)
    round_num = args.round or (int(prev.get("last_round", 0)) + 1)

    now_epoch = parsed["phase2_ts"].get("01_game-ru") or parsed["end_epoch"]
    if not now_epoch:
        if parsed["start_utc"]:
            dt = datetime.strptime(parsed["start_utc"], "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
            now_epoch = int(dt.timestamp()) + 15
        else:
            now_epoch = int(datetime.now(timezone.utc).timestamp())
    now_utc = parsed["end_utc"] or datetime.fromtimestamp(now_epoch, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    print(f"ROUND={round_num} SNAP_UTC={now_utc} SNAP_EPOCH={now_epoch}")
    if parsed["missing_phase2"]:
        print(f"MISSING_PHASE2={parsed['missing_phase2']}")
    if parsed["finedaily_game_ru_reqs"] is not None:
        print(f"FINEDAILY_REAL_QPS={parsed['finedaily_game_ru_reqs'] / 300.0:.1f} (game-ru hosts={parsed['finedaily_game_ru_reqs']})")

    ru = parsed["phase2_nodes"].get("01_game-ru")
    prev_ru = prev.get("game_ru_zstd_18089", {})
    prev_epoch = int(prev_ru.get("snap_epoch") or prev.get("last_epoch") or 0)
    if ru and prev_ru and prev_epoch and now_epoch > prev_epoch:
        dt_sec = now_epoch - prev_epoch
        d_wo = ru["wire_out_bytes"] - prev_ru["wire_out_bytes"]
        d_wi = ru["wire_in_bytes"] - prev_ru["wire_in_bytes"]
        d_ro = ru["raw_out_bytes"] - prev_ru["raw_out_bytes"]
        d_ri = ru["raw_in_bytes"] - prev_ru["raw_in_bytes"]
        wo_m = d_wo * 8 / dt_sec / 1e6
        wi_m = d_wi * 8 / dt_sec / 1e6
        ro_m = d_ro * 8 / dt_sec / 1e6
        ri_m = d_ri * 8 / dt_sec / 1e6
        sav_out = (1.0 - d_wo / d_ro) * 100.0 if d_ro > 0 else 0.0
        sav_in = (1.0 - d_wi / d_ri) * 100.0 if d_ri > 0 else 0.0
        print(f"BW_DELTA_SEC={dt_sec}s")
        print(f"  RU->DE: wire={wo_m:.2f}Mbps ({wo_m/30*100:.1f}% of 30M) | raw={ro_m:.2f}Mbps ({ro_m/30*100:.1f}%) | saved={sav_out:.1f}%")
        print(f"  DE->RU: wire={wi_m:.2f}Mbps ({wi_m/30*100:.1f}% of 30M) | raw={ri_m:.2f}Mbps ({ri_m/30*100:.1f}%) | saved={sav_in:.1f}%")
        print(
            f"  game-ru zstd_18089 deltas: conns=+{ru['total_conns']-prev_ru['total_conns']} "
            f"dial_errors=+{ru['dial_errors']-prev_ru['dial_errors']} "
            f"half_close=+{ru['half_close_timeouts']-prev_ru['half_close_timeouts']} "
            f"overloaded=+{ru['overloaded_conns']-prev_ru['overloaded_conns']}"
        )

    kaopu_start = int(prev.get("kaopu_plan_b_start_epoch", 1797246360))
    uptime_h = (now_epoch - kaopu_start) / 3600.0
    mph = parsed["phase2_nodes"].get("08_mphmedia.pro")
    dm = parsed["phase2_nodes"].get("09_dramamore.click")
    prev_k = prev.get("kaopu_plan_b", {})
    if mph and dm:
        tot_conns = mph["total_conns"] + dm["total_conns"]
        tot_ret = mph.get("dial_retries", 0) + dm.get("dial_retries", 0)
        tot_err = mph["dial_errors"] + dm["dial_errors"]
        d_mph_c = mph["total_conns"] - prev_k.get("mphmedia.pro", {}).get("total_conns", mph["total_conns"])
        d_dm_c = dm["total_conns"] - prev_k.get("dramamore.click", {}).get("total_conns", dm["total_conns"])
        d_mph_r = mph.get("dial_retries", 0) - prev_k.get("mphmedia.pro", {}).get("dial_retries", mph.get("dial_retries", 0))
        d_dm_r = dm.get("dial_retries", 0) - prev_k.get("dramamore.click", {}).get("dial_retries", dm.get("dial_retries", 0))
        d_mph_e = mph["dial_errors"] - prev_k.get("mphmedia.pro", {}).get("dial_errors", mph["dial_errors"])
        d_dm_e = dm["dial_errors"] - prev_k.get("dramamore.click", {}).get("dial_errors", dm["dial_errors"])
        ok_rate = (1.0 - tot_err / tot_conns) * 100.0 if tot_conns else 100.0
        print(
            f"KAOPU_PLAN_B: uptime={uptime_h:.1f}h ({uptime_h/24:.2f}d) "
            f"conns={tot_conns:,} (+{d_mph_c+d_dm_c:,}: dm+{d_dm_c}, mph+{d_mph_c}) "
            f"retries={tot_ret:,} (+{d_mph_r+d_dm_r}: dm+{d_dm_r}, mph+{d_mph_r}) "
            f"errors={tot_err} (+{d_mph_e+d_dm_e}) conn_ok={ok_rate:.4f}%"
        )

    y_map = {
        "03_dramacloud.click": "dramacloud.click",
        "04_finedaily.click": "finedaily.click",
        "05_tech52.org": "tech52.org",
        "06_finefuzzy.click": "finefuzzy.click",
        "07_basearena.click": "basearena.click",
        "10_eastframe.click": "eastframe.click",
        "11_fastspeed.click": "fastspeed.click",
    }
    prev_y = prev.get("yandex_dial_errors", {})
    y_parts = []
    for k, dom in y_map.items():
        node = parsed["phase2_nodes"].get(k)
        if node:
            de = node["dial_errors"]
            dde = de - prev_y.get(dom, de)
            y_parts.append(f"{dom}={de}(+{dde})")
        else:
            y_parts.append(f"{dom}=MISSING")
    print("YANDEX_DIAL_ERRORS: " + ", ".join(y_parts))

    if prev.get("active_alerts"):
        print(f"ACTIVE_FEISHU_ALERTS={json.dumps(prev['active_alerts'], ensure_ascii=False)}")
    else:
        print("ACTIVE_FEISHU_ALERTS=NONE")

    if args.update_state:
        new_state = {
            "schema_version": 1,
            "last_round": round_num,
            "last_utc": now_utc,
            "last_epoch": now_epoch,
            "kaopu_plan_b_start_utc": prev.get("kaopu_plan_b_start_utc", "2026-12-14 11:06:00 UTC"),
            "kaopu_plan_b_start_epoch": kaopu_start,
            "game_ru_zstd_18089": prev_ru,
            "kaopu_plan_b": prev_k,
            "yandex_dial_errors": dict(prev_y),
            "active_alerts": prev.get("active_alerts", {}),
        }
        if ru:
            new_state["game_ru_zstd_18089"] = {
                "snap_epoch": now_epoch,
                "total_conns": ru["total_conns"],
                "dial_errors": ru["dial_errors"],
                "half_close_timeouts": ru["half_close_timeouts"],
                "overloaded_conns": ru["overloaded_conns"],
                "wire_out_bytes": ru["wire_out_bytes"],
                "wire_in_bytes": ru["wire_in_bytes"],
                "raw_out_bytes": ru["raw_out_bytes"],
                "raw_in_bytes": ru["raw_in_bytes"],
            }
        if mph:
            new_state["kaopu_plan_b"]["mphmedia.pro"] = {
                "total_conns": mph["total_conns"],
                "dial_retries": mph.get("dial_retries", 0),
                "dial_errors": mph["dial_errors"],
                "half_close_timeouts": mph.get("half_close_timeouts", 0),
            }
        if dm:
            new_state["kaopu_plan_b"]["dramamore.click"] = {
                "total_conns": dm["total_conns"],
                "dial_retries": dm.get("dial_retries", 0),
                "dial_errors": dm["dial_errors"],
                "half_close_timeouts": dm.get("half_close_timeouts", 0),
            }
        for k, dom in y_map.items():
            node = parsed["phase2_nodes"].get(k)
            if node:
                new_state["yandex_dial_errors"][dom] = node["dial_errors"]
        atomic_write_json(STATE_FILE, new_state)
        print(f"STATE_UPDATED={STATE_FILE} (round={round_num})")


if __name__ == "__main__":
    main()
