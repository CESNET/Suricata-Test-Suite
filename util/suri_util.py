"""
Author(s):  Adam Kiripolský <adam.kiripolsky@cesnet.cz>
            Matyáš Sedmidubský <matyas.sedmidubsky@cesnet.cz>
            Dávid Hanko <david.hanko@cesnet.cz>

Copyright: (C) 2023 - 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause
"""

from dataclasses import dataclass, field
import json
import jq
import logging
import time
import os.path
import re

import matplotlib.pyplot as plt

from file_read_backwards import FileReadBackwards
from typing import Any, List
from pathlib import Path
from shutil import copy as copy_content

logger = logging.getLogger(__name__)


class DropRateError(Exception):
    """Custom exception for drop rate calculation errors."""

    pass


class GetStatsError(Exception):
    """Custom exception for get stats errors."""

    pass


class MultiplierNotFoundError(Exception):
    """Custom exception raised when binary search fails to find a suitable multiplier."""

    pass


SHUTDOWN_STATS_PATTERN = re.compile(
    r"Notice: device: (?P<interface>\S+): packets: (?P<packets>\d+), "
    r"drops: (?P<drops>\d+) \((?P<drop_rate>\d+(?:\.\d+)?)%\), "
    r"invalid chksum: (?P<invalid_checksums>\d+)"
    r"(?: \[LiveDeviceListClean:util-device\.c:\d+\])?"
)


@dataclass(frozen=True)
class TestInfo:
    result_path: str
    traffic_duration: int
    heatup_duration: int
    suricata_path_to_bin: str
    suricata_rules_paths: List[str]
    suricata_config_path: str
    comment: str = ""
    utilized_programs_info: dict = field(default_factory=dict)
    __test__: bool = False  # tell pytest that this class is not a test case


@dataclass
class RunInfo:
    multiplier: float = 0
    should_save_test_info: bool = True
    suricata_start_delay: int = 0
    trex_client_stats: dict | None = None
    trex_server_stats: dict | None = None
    trex_pretty_stats: dict = field(default_factory=dict)
    # actual transmit time; 0 means "not measured" (fall back to traffic_duration)
    transmit_seconds: float = 0.0
    # TRex transmit counters sampled at the start of the measurement window
    trex_tx_packets_at_start: int = 0
    trex_tx_bytes_at_start: int = 0
    trex_tx_pps_at_start: float = 0.0
    trex_tx_pps_samples: list[float] = field(default_factory=list)


def get_last_stats_line(file: str) -> str:
    with FileReadBackwards(file) as json_file:
        line: str = ""
        loaded_line: dict = {}

        while loaded_line.get("event_type", "") != "stats":
            line = json_file.readline()
            loaded_line = json.loads(line)

    return line


def put_last_stats_into_file(source_file: str, output_file: str):
    with open(output_file, "w") as new_file:
        new_file.write(get_last_stats_line(source_file))


def get_shutdown_capture_stats(file: str) -> dict[str, dict[str, int | float]]:
    """Read the final native capture counters for each interface.

    These counters cover Suricata's entire capture lifetime, including heatup.
    """
    stats: dict[str, dict[str, int | float]] = {}
    with open(file) as log_file:
        for line in log_file:
            match = SHUTDOWN_STATS_PATTERN.search(line)
            if match is None:
                continue

            values = match.groupdict()
            interface = values.pop("interface")
            stats[interface] = {
                "packets": int(values["packets"]),
                "drops": int(values["drops"]),
                "drop_rate": float(values["drop_rate"]),
                "invalid_checksums": int(values["invalid_checksums"]),
            }

    return stats


def _received_packets(stats: dict[str, Any]) -> int:
    capture = stats.get("capture", {})
    packets = capture.get("packets")
    if packets is None:
        return int(stats["decoder"]["pkts"])

    errors = capture.get("rx_errors")
    if errors is None:
        dpdk = capture.get("dpdk", {})
        errors = sum(
            int(dpdk.get(key, 0)) for key in ("imissed", "ierrors", "no_mbufs")
        )
    received = int(packets) - int(errors)
    if received < 0:
        raise ValueError("Capture receive errors exceed total packets")
    return received


def get_rx_packets_from_file(file: str, skip=0) -> int:
    json_loaded = json.loads(get_last_stats_line(file))
    pkts = _received_packets(json_loaded["stats"])
    skipped = get_rx_packets_until(file, skip)
    logger.debug("Ignored %d packets", skipped)
    if skipped > pkts:
        raise ValueError("Capture packet counters decreased during the run")
    return pkts - skipped


def get_rx_bytes_from_file(file: str, skip=0) -> int:
    json_loaded = json.loads(get_last_stats_line(file))
    bytes = jq.compile(".stats.decoder.bytes").input(json_loaded).first()

    try:
        skipped = get_rx_bytes_until(file, skip)
        logger.debug("Ignored %d bytes", skipped)
        return int(bytes) - skipped
    except ValueError:
        return 0


def get_rx_packets_until(file: str, until: int) -> int:
    try:
        json_file = open(file, "r")
    except FileNotFoundError:
        return 0

    json_loaded = json_file.read()
    output = (
        jq.compile(f"select(.stats.uptime >= {until}) | .stats")
        .input_text(json_loaded)
        .first()
    )
    if output is None:
        raise ValueError(f"No Suricata statistics found at or after uptime {until}")
    return _received_packets(output)


def get_rx_bytes_until(file: str, until: int) -> int:
    try:
        json_file = open(file, "r")
    except FileNotFoundError:
        return 0

    json_loaded = json_file.read()
    output = (
        jq.compile(
            f"select(.stats.uptime >= {until})"
            "| [.] | first"
            "| {total: .stats.decoder.bytes, average: .stats.decoder.avg_pkt_size, missed: .stats.capture.dpdk.imissed}"
        )
        .input_text(json_loaded)
        .first()
    )

    try:
        return int(output["total"]) - int(output["missed"]) * int(output["average"])
    except ValueError:
        return 0


def get_flow_filtered_packets_from_file(file: str, skip=0) -> int:
    json_loaded = json.loads(get_last_stats_line(file))
    flow_filtered = (
        jq.compile(".stats.capture.dpdk.rte_flow_filtered").input(json_loaded).first()
    )

    try:
        skipped = get_flow_filtered_packets_until(file, skip)
        logger.debug("Ignored %d flow filtered packets", skipped)
        return int(flow_filtered) - skipped
    except (ValueError, TypeError):
        return 0


def get_flow_filtered_packets_until(file: str, until: int) -> int:
    try:
        json_file = open(file, "r")
    except FileNotFoundError:
        return 0

    json_loaded = json_file.read()
    output = (
        jq.compile(
            f"select(.stats.uptime >= {until})"
            "| [.] | first"
            "| .stats.capture.dpdk.rte_flow_filtered"
        )
        .input_text(json_loaded)
        .first()
    )

    try:
        return int(output)
    except (ValueError, TypeError):
        return 0


def get_stats_from_string(lines: str) -> str:
    result_line = ""
    split_lines = lines.split("/n")

    for i in range(len(split_lines) - 1, -1, -1):
        if "decoder" in split_lines[i]:
            result_line = split_lines[i]
            break

    json_loaded = json.loads(result_line)
    return jq.compile(".stats.decoder.pkts").input(json_loaded).first()


def is_running(stdout: str) -> bool:
    try:
        json_loaded = json.loads(stdout)
    except Exception:
        return False
    return jq.compile(".return").input(json_loaded).first() == "OK"


def convert_multiplier_to_str(multiplier: float) -> str:
    return (
        "unspecified_multiplier" if multiplier == 0 else f"multiplier_{str(multiplier)}"
    )


def save_stats(
    params, request, test_info: TestInfo, run_info: RunInfo
) -> dict[str, Any]:
    multiplier_str: str = convert_multiplier_to_str(run_info.multiplier)
    output_dir: str = os.path.join(test_info.result_path, multiplier_str)
    aggregated_output_path = os.path.join(test_info.result_path, "aggregated.json")

    os.makedirs(Path(output_dir), exist_ok=True)
    logger.debug(
        "Saving stats for multiplier=%s to %s", run_info.multiplier, output_dir
    )

    create_symlink_to_latest(test_info.result_path)

    if run_info.should_save_test_info:
        save_test_info(request, test_info, aggregated_output_path)
        run_info.should_save_test_info = False

    save_suricata_stats(request, output_dir)
    save_trex_stats(run_info, output_dir)
    return save_aggregated_stats(
        test_info, run_info, output_dir, aggregated_output_path, params
    )


def create_symlink_to_latest(result_path: str):
    latest_symlink = (
        Path(__file__).resolve().parent.parent / "results" / "artefacts" / "latest"
    )
    latest_symlink.parent.mkdir(parents=True, exist_ok=True)

    if latest_symlink.is_symlink() or latest_symlink.is_file():
        latest_symlink.unlink()
    elif latest_symlink.exists():
        raise FileExistsError(f"{latest_symlink} exists and is not a symlink")

    latest_symlink.symlink_to(Path(result_path).resolve())


def save_suricata_stats(request, output_dir: str):
    suricata_tmp_stats_path: str = f"/tmp/suricata-{os.environ['USER']}/"

    logger.debug(
        "Saving Suricata stats from %s to %s", suricata_tmp_stats_path, output_dir
    )

    if request.config.getoption("--collect-artifacts"):
        suricata_tmp_eve_path: str = os.path.join(suricata_tmp_stats_path, "eve.json")
        suricata_output_eve_path = os.path.join(output_dir, "eve.json")
        copy_content(suricata_tmp_eve_path, suricata_output_eve_path)

    suricata_tmp_eve_stats_path: str = os.path.join(
        suricata_tmp_stats_path, "eve-stats.json"
    )
    suricata_output_eve_stats_path = os.path.join(output_dir, "eve-stats.json")
    copy_content(suricata_tmp_eve_stats_path, suricata_output_eve_stats_path)

    suricata_tmp_log_path = os.path.join(suricata_tmp_stats_path, "suricata.log")
    suricata_output_log_path = os.path.join(output_dir, "suricata.log")
    copy_content(suricata_tmp_log_path, suricata_output_log_path)


def save_trex_stats(run_info: RunInfo, output_dir: str):
    logger.debug("Saving TRex stats to %s", output_dir)

    if run_info.trex_client_stats is not None:
        trex_client_output_path: str = os.path.join(output_dir, "trex_client.json")
        with open(trex_client_output_path, "w") as trex_client_stats_file:
            json.dump(run_info.trex_client_stats, trex_client_stats_file)

    if run_info.trex_server_stats is not None:
        trex_server_output_path: str = os.path.join(output_dir, "trex_server.json")
        with open(trex_server_output_path, "w") as trex_server_stats_file:
            json.dump(run_info.trex_server_stats, trex_server_stats_file)


def save_aggregated_stats(
    test_info: TestInfo,
    run_info: RunInfo,
    suri_stats_path: str,
    aggregated_output_path: str,
    params,
) -> dict[str, Any]:
    logger.debug("Saving aggregated stats to %s", aggregated_output_path)

    out_params = params.copy()
    out_params.update(
        dpdk_version=test_info.utilized_programs_info.get("dpdk_version", "undefined")
    )
    eve_stats_path = os.path.join(suri_stats_path, "eve-stats.json")
    delay_time = test_info.heatup_duration + run_info.suricata_start_delay
    # use the measured burst time when available, else the configured duration
    if run_info.transmit_seconds > 0:
        transmit_seconds = run_info.transmit_seconds
    elif test_info.traffic_duration < 0:
        transmit_seconds = 0
    else:
        transmit_seconds = test_info.traffic_duration
    trex_tx_packets = (
        run_info.trex_pretty_stats["opackets"] - run_info.trex_tx_packets_at_start
    )
    trex_tx_bytes = (
        run_info.trex_pretty_stats["obytes"] - run_info.trex_tx_bytes_at_start
    )
    suricata_rx_packets = get_rx_packets_from_file(eve_stats_path, skip=delay_time)

    output: dict = {
        "event": "test_results",
        "trex_multiplier": run_info.multiplier,
        "transmit_seconds": transmit_seconds,
        "suricata_rx_packets": suricata_rx_packets,
        "suricata_rx_bytes": get_rx_bytes_from_file(eve_stats_path, skip=delay_time),
        "suricata_rte_flow_filtered_packets": get_flow_filtered_packets_from_file(
            eve_stats_path, skip=delay_time
        ),
        "trex_tx_packets": trex_tx_packets,
        "trex_tx_bytes": trex_tx_bytes,
        "trex_tx_pps": (
            trex_tx_packets / transmit_seconds if transmit_seconds > 0 else 0.0
        ),
        "suricata_rx_pps": (
            suricata_rx_packets / transmit_seconds if transmit_seconds > 0 else 0.0
        ),
        "suricata_capture": get_shutdown_capture_stats(
            os.path.join(suri_stats_path, "suricata.log")
        ),
        "parameters": out_params,
    }

    with open(aggregated_output_path, "a+") as output_file:
        json.dump(output, output_file)
        output_file.write("\n")

    return output


def save_test_info(request, test_info: TestInfo, aggregated_output_path: str) -> None:
    logger.debug("Saving test info to %s", aggregated_output_path)

    cmd_comment: str = request.config.getoption("--test-comment")
    output: dict = {
        "event": "test_info",
        "test_name": request.function.__name__,
        "suricata_binary_path": test_info.suricata_path_to_bin,
        "rules_file_paths": test_info.suricata_rules_paths,
        "config_path": test_info.suricata_config_path,
        "suricata_version": test_info.utilized_programs_info.get(
            "suricata_version", "undefined"
        ),
        "dpdk_version": test_info.utilized_programs_info.get(
            "dpdk_version", "undefined"
        ),
        "test_comment": cmd_comment if cmd_comment != "" else test_info.comment,
    }

    with open(aggregated_output_path, "a+") as output_file:
        json.dump(output, output_file)
        output_file.write("\n")


def print_stats(trex_stats: List[int], suri_stats: List[str]):
    logger.info("Comparing TRex tx and Suricata rx stats")
    for i in range(len(trex_stats)):
        logger.info("Trex tx: %s | Suri rx: %s", trex_stats[i], suri_stats[i])


def make_graph(
    trx_multipliers: List[float], suri_stats: List[str], trx_stat: List[int]
):
    logger.debug("Generating performance graph")

    path_to_graph_directory: str = os.path.join(
        Path(__file__).parent, "results", "graphs"
    )
    time_format: str = "-".join(["%Y", "%m", "%d", "%H:%M"])
    path_to_graph: str = os.path.join(
        path_to_graph_directory, "suri_graph-" + time.strftime(time_format)
    )
    suri_rx: List[float] = [float(stat) for stat in suri_stats]
    trx_tx: List[float] = [float(stat) for stat in trx_stat]
    y_axis: List[float] = []

    os.makedirs(Path(path_to_graph_directory), exist_ok=True)
    for i in range(len(trx_tx)):
        y_axis.append(((trx_tx[i] - suri_rx[i]) / trx_tx[i]) * 100)

    plt.plot(trx_multipliers, y_axis)
    plt.xlabel("TRex cps multiplier")
    plt.ylabel("Suricata packets dropped in %")
    plt.title("Suricata performance test")
    plt.savefig(path_to_graph)


def get_trex_suri_stats(
    result_path: str | None = None, stats_to_get: List[str] | None = None
):
    """
    Gets stats from the latest result (or specified path) in the results/artefacts directory.

    When `path` is None, the symlink `results/artefacts/latest` is used to locate the
    most recent test result. This symlink is created/updated by `save_stats()` after
    each test run.

    The returned dictionary always includes a `"_source_path"` key containing the
    absolute path to the `aggregated.json` file the stats were read from, so callers
    can trace where the data originated.

    Inputs:
        result_path  -> Optional path to a specific result folder (e.g.
                        "results/artefacts/2026-07-03-12:00/test_https_simple").
                        If None, the `results/artefacts/latest` symlink is resolved.
        stats_to_get -> List of stat names to extract (e.g., ["suricata_rx_packets",
                        "trex_tx_packets"]). If None, returns all available stats.
    Output:
        Dictionary with requested stats and their values, plus a "_source_path" key.
    """
    if result_path is None:
        latest_symlink = (
            Path(__file__).resolve().parent.parent / "results" / "artefacts" / "latest"
        )
        if not latest_symlink.exists():
            raise GetStatsError(f"Latest symlink does not exist: {latest_symlink}")
        result_path = str(latest_symlink.resolve())

    path = Path(result_path) / "aggregated.json"
    if not path.exists():
        raise GetStatsError(f"No aggregated.json found in: {path}")

    results = None
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    if data.get("event") == "test_results":
                        results = data
                except json.JSONDecodeError:
                    continue

        if not results:
            raise GetStatsError(f"No 'test_results' event found in: {path}")

        if stats_to_get is None:
            results["_source_path"] = str(path)
            return results
        else:
            filtered = {key: results.get(key, None) for key in stats_to_get}
            filtered["_source_path"] = str(path)
            return filtered

    except GetStatsError:
        raise
    except Exception as e:
        raise GetStatsError(f"Failed to read stats: {e}")


def get_drop_rate():
    """
    Gets stats from the latest result in the results/artefacts directory and calculates drop rate.
    Input:
        None
    Output:
        Drop rate in % <0, 100>. [FLOAT]
        Raises DropRateError if unable to calculate drop rate.
    """
    try:
        stats = get_trex_suri_stats(
            stats_to_get=["suricata_rx_packets", "trex_tx_packets"]
        )
        suricata_rx = stats.get("suricata_rx_packets", 0)
        trex_tx = stats.get("trex_tx_packets", 0)

        if trex_tx == 0:
            raise DropRateError("TRex sent 0 packets, cannot calculate drop rate.")

        if suricata_rx > trex_tx:
            raise DropRateError(
                f"Suricata received {suricata_rx:,} packets, more than the "
                f"{trex_tx:,} packets transmitted by TRex; cannot calculate "
                "drop rate from inconsistent counters."
            )

        return (1.0 - (suricata_rx / trex_tx)) * 100.0

    except DropRateError:
        raise
    except Exception as e:
        raise DropRateError(f"Failed to calculate drop rate: {e}.")
