"""Scan orchestration service."""

from __future__ import annotations

import logging
import uuid

from spi.analyzers.risk_analyzer import RiskAnalyzer
from spi.collectors.network_collector import NetworkCollector
from spi.collectors.process_collector import ProcessCollector
from spi.collectors.service_collector import ServiceCollector
from spi.collectors.system_collector import SystemCollector
from spi.config import CollectionStatus, SPIConfig
from spi.models.endpoint import Endpoint
from spi.models.scan_result import ScanResult
from spi.utils.time_utils import utc_now_iso

logger = logging.getLogger(__name__)


class ScanService:
    """Orchestrates network, process, service collection and risk analysis."""

    def __init__(
        self,
        config: SPIConfig | None = None,
        network_collector: NetworkCollector | None = None,
        process_collector: ProcessCollector | None = None,
        service_collector: ServiceCollector | None = None,
        system_collector: SystemCollector | None = None,
        risk_analyzer: RiskAnalyzer | None = None,
    ) -> None:
        self.config = config or SPIConfig()
        self.network_collector = network_collector or NetworkCollector()
        self.process_collector = process_collector or ProcessCollector()
        self.service_collector = service_collector or ServiceCollector()
        self.system_collector = system_collector or SystemCollector()
        self.risk_analyzer = risk_analyzer or RiskAnalyzer(self.config)

    def run_scan(self) -> ScanResult:
        """Execute a full, non-destructive port and process inspection."""
        scan_id = uuid.uuid4().hex[:12]
        started_at = utc_now_iso()

        # 1. Host information
        sys_info = self.system_collector.collect()
        hostname = str(sys_info.get("hostname", ""))
        os_name = str(sys_info.get("operating_system", ""))
        os_version = str(sys_info.get("os_version", ""))
        is_admin = bool(sys_info.get("is_administrator", False))

        collectors_status: dict[str, str] = {
            "network": CollectionStatus.COMPLETE.value,
            "process": CollectionStatus.COMPLETE.value,
            "service": CollectionStatus.COMPLETE.value,
            "system": CollectionStatus.COMPLETE.value,
        }
        all_errors: list[str] = []

        # 2. Network endpoints
        endpoints, net_errors = self.network_collector.collect()
        if net_errors:
            all_errors.extend(net_errors)
            collectors_status["network"] = (
                CollectionStatus.PARTIAL.value if endpoints else CollectionStatus.UNAVAILABLE.value
            )

        # 3. Process metadata enrichment
        pids = {ep.pid for ep in endpoints if ep.pid is not None}
        proc_map = self.process_collector.collect_for_pids(pids)

        proc_errors: list[str] = []
        for ep in endpoints:
            if ep.pid is not None and ep.pid in proc_map:
                p_info = proc_map[ep.pid]
                ep.process_name = p_info.name
                ep.executable_path = p_info.executable_path
                ep.process_username = p_info.username
                ep.process_create_time = p_info.create_time
                if p_info.errors:
                    ep.collection_errors.extend(p_info.errors)
                    ep.collection_status = CollectionStatus.PARTIAL
                    proc_errors.extend(p_info.errors)

        if proc_errors:
            all_errors.extend(proc_errors)
            collectors_status["process"] = CollectionStatus.PARTIAL.value

        # 4. Service mapping enrichment
        svc_errors = self.service_collector.errors
        if svc_errors:
            all_errors.extend(svc_errors)
            collectors_status["service"] = CollectionStatus.PARTIAL.value

        for ep in endpoints:
            if ep.pid is not None:
                service_names = self.service_collector.get_service_names_for_pid(ep.pid)
                ep.service_names = service_names

        # 5. Risk analysis
        findings = self.risk_analyzer.analyze(
            endpoints=endpoints,
            collector_errors=all_errors,
            is_admin=is_admin,
        )

        # 6. Assemble ScanResult
        result = ScanResult(
            schema_version=self.config.schema_version,
            scan_id=scan_id,
            scan_started_at=started_at,
            hostname=hostname,
            operating_system=os_name,
            os_version=os_version,
            application_version="1.0.0",
            is_administrator=is_admin,
            collectors_status=collectors_status,
            endpoints=endpoints,
            findings=findings,
            errors=all_errors,
        )

        result.finalize()
        return result
