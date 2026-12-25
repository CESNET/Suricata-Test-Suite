"""
Author(s):  Eliška Červinková <eliska.cervinkova@cesnet.cz>
            Adam Kiripolský <adam.kiripolsky@cesnet.cz>
            Matyáš Sedmidubský <matyas.sedmidubsky@cesnet.cz>
            Dávid Hanko <david.hanko@cesnet.cz>

Copyright: (C) 2023 - 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause
"""

import json
import logging
import os
import time
import os.path

from lbr_testsuite.executable import executable, remote_executor, ExecutableProcessError
from util.suri_util import get_last_stats_line, is_running
from typing import List

logger = logging.getLogger(__name__)


SURI_PID = "/var/run/suricata.pid"
DEFALUT_CONF_FILE = "/etc/suricata/suricata.yaml"
DEFAULT_RULES_FILE = "/var/lib/suricata/rules/suricata.rules"
REMOTE_SURICATA_DIR = f"/tmp/suricata-{int(time.time())}/"


class SuriDown(Exception):
    """Exception raised for custom error, if Suricata is down."""

    pass


class Suricata_manager:
    def __init__(
        self,
        request,
        suricata_tmp_stats_path: str,
        interface: str,
        capture_mode: str,
        workers: List[int] = [],
        asynch: bool = False,
        log_dir: str = "/var/log/suricata",
        conf_file: str = DEFALUT_CONF_FILE,
        rules_file: str = DEFAULT_RULES_FILE,
    ):
        """Class Suricata_manager for controlling Suricata instance on remote machine

        Parameters
        ----------
        request : fixture
            Special pytest fixture used for retrieving command
            line parameters in this case.
        suricata_tmp_stats_path: str
            Path to temporary eve.json file on local machine
            that is overwritten with every run of Suricata.
        interface: str
            Interface for Suricata
        capture_mode: str
            Suricata's capture mode for run
        workers: List[int]
            List of Suricata threads
        asynch: bool
            Flag whether to wait for the start of Suricata
            automatically or run other commands meanwhile.

            If true, method Suricata_manager.wait_on_start()
            needs to be used in the pytest file.
        log_file: str
            Path to directory where Suricata statistics and log are stored
        conf_file: str
            Path to Suricata configuration file
        rule_file: str
            Path to Suricata rules file
        """

        self.log_dir: str
        self.conf_file: str
        self.rules_file: str

        self.host_server = request.config.getoption("--remote-host")
        self.pcie_adress = interface
        self.capture_mode = capture_mode
        self.user: str = os.environ["USER"]

        self.local_tmp_stats: str = suricata_tmp_stats_path
        self.asynch: bool = asynch
        self.workers: List[int] = workers
        self._pid_file = SURI_PID

        self.host_executor: remote_executor.Executor = remote_executor.RemoteExecutor(
            host=self.host_server, user=self.user
        )

        logger.debug(
            "Initializing Suricata manager: host=%s interface=%s capture_mode=%s",
            self.host_server,
            self.pcie_adress,
            self.capture_mode,
        )

        self.addfinalizer(request)
        self._set_log(log_dir)
        self._set_conf(request, conf_file)
        self._set_rules(rules_file)
        self._change_remote_dir_permissions()

        self.last_start_delay: int = 0
        self.stats_ready = False

    def addfinalizer(self, request):
        request.addfinalizer(self.kill)

    def _set_log(self, log_dir: str):
        self.log_dir = log_dir

    def _set_conf(self, request, conf_file: str):
        """Set configuration file for Suricata.
            Hierarchy of precedence which configration file to use:
            1. File set in command line when running pytest
            2. File set in Suricata_manager constructor
            3. DEFALUT_CONF_FILE

            All configuration files except DEFALUT_CONF_FILE need to be
            stored on the machine that runs pytests as they are automatically copied
            to the remote machine that runs Suricata.

        Parameters
        ----------
        request : fixture
            Special pytest fixture used for retrieving command
            line parameters in this case.
        conf_file : str
            Path to Suricata configuration file.
        """
        if conf_file != DEFALUT_CONF_FILE:
            file_name: str = conf_file.split("/")[-1]
            remote_conf_file = f"{REMOTE_SURICATA_DIR}{file_name}"

            logger.debug("Copying config %s to remote %s", conf_file, remote_conf_file)
            process_copy_conf_to_remote = executable.Tool(
                f"rsync -a {conf_file} {self.user}@{self.host_server}:{REMOTE_SURICATA_DIR}"
            )
            process_copy_conf_to_remote.run()
            self.conf_file = remote_conf_file
        else:
            self.conf_file = conf_file

    def _set_rules(self, rules_file: str):
        """Set Suricata rules file and copy the file onto remote machine running suricata.

        Parameters
        ----------
        rules_file: str
            Path to local Suricata rules file
        """
        if rules_file != DEFAULT_RULES_FILE and "/dev/null" not in rules_file:
            file_name: str = rules_file.split("/")[-1]
            remote_rules_file = f"{REMOTE_SURICATA_DIR}{file_name}"

            logger.debug("Copying rules %s to remote %s", rules_file, remote_rules_file)
            process_copy_rules_to_remote = executable.Tool(
                f"rsync -a {rules_file} {self.user}@{self.host_server}:{REMOTE_SURICATA_DIR}"
            )
            process_copy_rules_to_remote.run()
            rules_file = remote_rules_file

        self.rules_file = rules_file
        logger.debug("Using rules file: %s", self.rules_file)

    def get_path_to_binary(self) -> str:
        process_copy_conf_to_remote = executable.Tool(
            "which suricata",
            sudo=True,
            executor=self.host_executor,
            failure_verbosity="no-error",
        )
        stdout, stderr = process_copy_conf_to_remote.run()

        assert stderr == "", "Could not find Suricata in PATH"
        binary_path = stdout.strip()
        logger.debug("Suricata binary path: %s", binary_path)
        return binary_path

    def _change_remote_dir_permissions(self):
        process_set_permissions = executable.Tool(
            f"""if [ -d {REMOTE_SURICATA_DIR} ];
                                                then chmod -R 766 {REMOTE_SURICATA_DIR};
                                                else exit 0;
                                                fi""",
            sudo=True,
            executor=self.host_executor,
        )
        process_set_permissions.run()

    def kill(self):
        logger.debug("Killing Suricata process on %s", self.host_server)
        proccess_kill = executable.Tool(
            "pkill Suricata-Main || true", sudo=True, executor=self.host_executor
        )
        proccess_kill.run()

    def is_alive(self):
        process_find_suri_process = executable.Tool(
            "ps aux | grep suricata | grep -v grep || true",
            sudo=True,
            executor=self.host_executor,
        )
        suri = process_find_suri_process.run()[0]
        if not suri:
            logger.error("Suricata process not found on %s", self.host_server)
            raise SuriDown
        logger.debug("Suricata process found on %s", self.host_server)

    def wait_on_start(self) -> None:
        """Wait until Suricata is started, then continue"""
        can_continue = False
        start_time = time.time()
        while not can_continue:
            process_wait_on_start = executable.Tool(
                "suricatasc -c uptime",
                sudo=True,
                executor=self.host_executor,
                failure_verbosity="no-error",
            )

            try:
                stdout, _ = process_wait_on_start.run()
                can_continue = is_running(stdout)
            except ExecutableProcessError:
                can_continue = False
                logger.debug("Suricata is not started yet")
                self.is_alive()

            if not can_continue:
                time.sleep(1)

        self.last_start_delay = int(time.time() - start_time)
        logger.info("Suricata started after %d seconds", self.last_start_delay)

    def _wait_for_clean_start(self) -> None:
        """Wait until previous instance of Suricata is fully shut down, then continue."""
        can_continue = False
        while not can_continue:
            time.sleep(3)
            process_wait_on_end = executable.Tool(
                "suricatasc -c uptime",
                sudo=True,
                executor=self.host_executor,
                failure_verbosity="no-error",
            )

            try:
                stdout, _ = process_wait_on_end.run()
                can_continue = not is_running(stdout)
                logger.debug("Other Suricata instance is running, waiting for finish")
                self.kill()

            except ExecutableProcessError:
                can_continue = True

        logger.debug("Previous Suricata instance finished")

    def start(self) -> None:
        """Remove stale state and start Suricata as a daemon remotely."""
        self.stats_ready = False
        self._wait_for_clean_start()

        remote_stats = [
            os.path.join(self.log_dir, filename)
            for filename in ("eve.json", "eve-stats.json", "suricata.log")
        ]
        process_destroy_remote_stats = executable.Tool(
            f"rm -f {self._pid_file} {' '.join(remote_stats)}",
            sudo=True,
            executor=self.host_executor,
        )
        process_destroy_remote_stats.run()

        local_stats_dir = os.path.join(self.local_tmp_stats, f"suricata-{self.user}")
        process_destroy_tmp_files = executable.Tool(
            f"rm -rf {local_stats_dir}",
            sudo=True,
        )
        process_destroy_tmp_files.run()

        suri_cmd = f"suricata -c {self.conf_file} -l {self.log_dir} -S {self.rules_file} -D --{self.capture_mode} --pidfile {self._pid_file}"
        logger.info("Starting Suricata: %s", suri_cmd)
        process_suri = executable.Tool(suri_cmd, sudo=True, executor=self.host_executor)
        process_suri.run()

        if not self.asynch:
            self.wait_on_start()
        else:
            logger.debug("Suricata started asynchronously")

    def _wait_for_stats_file(self) -> None:
        """Wait for a stable, nonempty EVE stats file after shutdown."""
        stats_path = os.path.join(self.log_dir, "eve-stats.json")
        process_stats_size = executable.Tool(
            f"stat -c %s {stats_path}",
            sudo=True,
            executor=self.host_executor,
            failure_verbosity="no-error",
        )

        previous_size = -1
        stable_checks = 0
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                stdout, _ = process_stats_size.run()
                current_size = int(stdout.strip())
            except (ExecutableProcessError, ValueError):
                current_size = -1

            if current_size > 0 and current_size == previous_size:
                stable_checks += 1
                if stable_checks >= 2:
                    return
            else:
                stable_checks = 0
            previous_size = current_size
            time.sleep(1)

        raise SuriDown("Suricata statistics file did not stabilize within 30 seconds")

    def stop(self) -> None:
        """Stop Suricata gracefully and fetch its final statistics."""
        if self.stats_ready:
            return

        proccess_get_pid = executable.Tool(
            "pidof suricata",
            sudo=True,
            executor=self.host_executor,
            failure_verbosity="no-error",
        )

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                suri_pid, _ = proccess_get_pid.run()

                proccess_kill = executable.Tool(
                    f"kill -15 {suri_pid}",
                    sudo=True,
                    executor=self.host_executor,
                    failure_verbosity="no-error",
                )
                proccess_kill.run()
                time.sleep(2)

            except ExecutableProcessError:
                try:
                    check_successful_end_process = executable.Tool(
                        f'cd {self.log_dir} && cat suricata.log | grep "Notice: suricata: Signal Received.  Stopping engine."',
                        sudo=True,
                        executor=self.host_executor,
                    )
                    check_successful_end_process.run()
                except ExecutableProcessError:
                    logger.error("Suricata did not stop gracefully")
                    raise SuriDown

                break
        else:
            raise SuriDown("Suricata did not stop within 30 seconds")

        self._wait_for_stats_file()
        logger.debug(
            "Copying Suricata logs from %s:%s to local %s",
            self.host_server,
            self.log_dir,
            self.local_tmp_stats,
        )
        process_copy_result_to_local = executable.Tool(
            f"rsync -r {self.user}@{self.host_server}:{self.log_dir}/ {self.local_tmp_stats}/suricata-{self.user}/"
        )
        process_copy_result_to_local.run()
        stats_path = os.path.join(
            self.local_tmp_stats, f"suricata-{self.user}", "eve-stats.json"
        )
        try:
            stats = json.loads(get_last_stats_line(stats_path))
            if not isinstance(stats.get("stats"), dict):
                raise ValueError("Missing stats object")
        except (OSError, ValueError) as exc:
            raise SuriDown(
                f"Invalid Suricata statistics in {stats_path}: {exc}"
            ) from exc
        self.stats_ready = True
