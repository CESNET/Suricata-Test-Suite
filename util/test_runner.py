"""
Author(s):  Dávid Hanko <david.hanko@cesnet.cz>

Copyright: (C) 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

Test runner class for Suricata tests.

Provide a common interface for running Suricata tests, including setup, traffic generation, and stats collection.
"""

import logging
from time import sleep, time

import pytest

from assets.trex.traffic_profiles.trex_client_manager import BaseTrexClientManager
from conftest import fmt_bytes, fmt_thousands
from util.suri_util import RunInfo, TestInfo, save_stats
from util.suricata_manager import Suricata_manager, SuriDown

logger = logging.getLogger(__name__)


def _apply_cli_overrides(params: dict, request: pytest.FixtureRequest) -> dict:
    """Return params merged with --suricata-set KEY=VALUE CLI overrides.

    Overrides win over parametrized values so that result metadata reflects
    the configuration Suricata actually ran with.
    """
    overrides: dict[str, str] = {}
    for kv in request.config.getoption("--suricata-set") or []:
        key, sep, value = kv.partition("=")
        if sep:
            overrides[key] = value
    if not overrides:
        return params
    return {**params, **overrides}


class TestRun:
    def __init__(
        self,
        suri_daemon: Suricata_manager,
        test_info: TestInfo,
        params: dict,
        request: pytest.FixtureRequest,
    ):
        self.suri_daemon = suri_daemon
        self.test_info = test_info
        self.params = _apply_cli_overrides(params, request)
        self.request = request

    def _before_traffic(self, multiplier: float, duration: int):
        """Prepare TRex before suricata starts (e.g. reset)."""

    def _run_traffic(self, multiplier: float, duration: int, run_info: RunInfo):
        """Generate traffic. Suricata is already running."""
        raise NotImplementedError("subclass must implement _run_traffic")

    def _collect_stats(self, run_info: RunInfo):
        """Attach TRex stats to *run_info* after traffic completes."""

    def execute(self, multiplier: float, duration: int | None = None):
        if duration is None:
            duration = self.test_info.traffic_duration

        self._before_traffic(multiplier, duration)

        try:
            self.suri_daemon.start()
        except SuriDown:
            pytest.fail("Suricata is down.")

        start_time = time()
        run_info = RunInfo(multiplier=multiplier)

        try:
            self._run_traffic(multiplier, duration, run_info)
        finally:
            try:
                self.suri_daemon.stop()
            except SuriDown:
                pytest.fail("Suricata was down.")

        self._collect_stats(run_info)
        stats = save_stats(self.params, self.request, self.test_info, run_info)

        logger.info(
            "Run ended (%ds %s/%s pkts, %s/%s)",
            int(time() - start_time),
            fmt_thousands(stats["suricata_rx_packets"]),
            fmt_thousands(stats["trex_tx_packets"]),
            fmt_bytes(stats["suricata_rx_bytes"]),
            fmt_bytes(stats["trex_tx_bytes"]),
        )


class TrexTestRun(TestRun):
    """Test runner for all TRex modes (ASTF / STF / STL) via BaseTrexClientManager."""

    def __init__(
        self,
        trex_client: BaseTrexClientManager,
        suri_daemon: Suricata_manager,
        test_info: TestInfo,
        params: dict,
        request: pytest.FixtureRequest,
    ):
        super().__init__(suri_daemon, test_info, params, request)
        self.trex_client = trex_client

    def _before_traffic(self, multiplier: float, duration: int):
        self.trex_client.multiplier = multiplier
        self.trex_client.duration = duration
        self.trex_client.prepare()

    def _run_traffic(self, multiplier: float, duration: int, run_info: RunInfo):
        heatup = self.test_info.heatup_duration

        if heatup:
            saved_duration = self.trex_client.duration
            self.trex_client.duration = heatup
            self.trex_client.run(blocking=True, run_info=run_info)

            sleep(2)  # wait for counters to synchronise
            self.trex_client.duration = saved_duration

            trex_stats = self.trex_client.stats()
            suri_stats = self.suri_daemon.stats()

            run_info.suricata_rx_packets_at_start = suri_stats.get("decoder", {})[
                "pkts"
            ]
            run_info.suricata_rx_bytes_at_start = suri_stats.get("decoder", {})["bytes"]
            run_info.suricata_flow_packets_at_start = (
                suri_stats.get("capture", {})
                .get("dpdk", {})
                .get("rte_flow_filtered", 0)
            )
            # trex `*_at_start` are not set, because these stats are separate
            # from what is saved in `run_info` by `_collect_stats`

            logger.debug(
                "Heatup finished (%s/%s pkts, %s/%s)",
                fmt_thousands(run_info.suricata_rx_packets_at_start),
                fmt_thousands(trex_stats.get_tx_packets()),
                fmt_bytes(run_info.suricata_rx_bytes_at_start),
                fmt_bytes(trex_stats.get_tx_bytes()),
            )

        self.trex_client.run(blocking=True, run_info=run_info)

    def _collect_stats(self, run_info: RunInfo):
        self.trex_client.update_runinfo(run_info)
