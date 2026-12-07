"""
soar/config_store.py
Quản lý cấu hình tập trung cho SOAR Agent, Wazuh Realtime Ingestion,
Neo4j Knowledge Base và Playbook Engine.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

CONFIG_FILE_PATH = Path(__file__).resolve().parent.parent / "data" / "soar_config.json"
logger = logging.getLogger(__name__)
SYSTEM_CONFIG_KEY = "soar_global_config"


@dataclass
class WazuhConfig:
    min_rule_level: int = 7
    enabled_groups: List[str] = field(default_factory=lambda: ["web", "attack", "sysmon", "authentication_failed"])
    webhook_enabled: bool = True
    deduplication_window_seconds: int = 300


@dataclass
class AgentConfig:
    # Display/config value for the console. The runtime model is resolved by soar/gemini_models.py
    # (GEMINI_MODEL_INVESTIGATION / GEMINI_MODEL); these defaults mirror its benchmarked defaults.
    model: str = "models/gemini-3.5-flash-lite"
    fallback_model: str = "models/gemini-3.1-flash-lite"
    temperature: float = 0.1
    advisory_only_mode: bool = True  # Luôn bật chế độ an toàn: Chưa thực thi Block/Kill trực tiếp
    human_in_the_loop_required: bool = True
    max_evidence_refs: int = 5


@dataclass
class Neo4jKnowledgeConfig:
    max_graph_hops: int = 2
    query_timeout_seconds: int = 5
    live_traversal_enabled: bool = True
    knowledge_labels: List[str] = field(default_factory=lambda: [
        "Technique", "AttackTactic", "AttackScenario", "Tool", "DetectionRule"
    ])


@dataclass
class PlaybookConfig:
    web_attack_playbook: bool = True
    webshell_playbook: bool = True
    bruteforce_playbook: bool = True
    execution_mode: str = "ADVISORY"  # "ADVISORY" (Mặc định) | "SIMULATED" | "DISABLED"


@dataclass
class SOARGlobalConfig:
    wazuh: WazuhConfig = field(default_factory=WazuhConfig)
    agent: AgentConfig = field(default_factory=AgentConfig)
    neo4j_kb: Neo4jKnowledgeConfig = field(default_factory=Neo4jKnowledgeConfig)
    playbooks: PlaybookConfig = field(default_factory=PlaybookConfig)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "wazuh": asdict(self.wazuh),
            "agent": asdict(self.agent),
            "neo4j_kb": asdict(self.neo4j_kb),
            "playbooks": asdict(self.playbooks),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> SOARGlobalConfig:
        wazuh_data = data.get("wazuh", {})
        agent_data = data.get("agent", {})
        neo4j_data = data.get("neo4j_kb", {})
        playbook_data = data.get("playbooks", {})

        return cls(
            wazuh=WazuhConfig(**wazuh_data) if isinstance(wazuh_data, dict) else WazuhConfig(),
            agent=AgentConfig(**agent_data) if isinstance(agent_data, dict) else AgentConfig(),
            neo4j_kb=Neo4jKnowledgeConfig(**neo4j_data) if isinstance(neo4j_data, dict) else Neo4jKnowledgeConfig(),
            playbooks=PlaybookConfig(**playbook_data) if isinstance(playbook_data, dict) else PlaybookConfig(),
        )


class ConfigManager:
    """Singleton quản lý đọc/ghi cấu hình SOAR."""

    def __init__(self, filepath: Path = CONFIG_FILE_PATH):
        self.filepath = filepath
        from soar.iam.db import engine

        self._use_postgres = engine.dialect.name == "postgresql"
        self.config = SOARGlobalConfig()
        self._loaded = False

    def _load(self) -> SOARGlobalConfig:
        if self._use_postgres:
            from soar.iam.db import SessionFactory
            from soar.persistence.models import SoarSystemSetting

            with SessionFactory() as session:
                setting = session.get(SoarSystemSetting, SYSTEM_CONFIG_KEY)
                if setting:
                    return SOARGlobalConfig.from_dict(setting.value)

            cfg = self._load_legacy_file()
            self._save_postgres(cfg)
            logger.info("Initialized PostgreSQL SOAR settings from local configuration or defaults.")
            return cfg

        if self.filepath.exists():
            return self._load_legacy_file()
        cfg = SOARGlobalConfig()
        self._save_file(cfg)
        return cfg

    def _load_legacy_file(self) -> SOARGlobalConfig:
        if self.filepath.exists():
            try:
                data = json.loads(self.filepath.read_text(encoding="utf-8"))
                return SOARGlobalConfig.from_dict(data)
            except (OSError, json.JSONDecodeError) as exc:
                raise RuntimeError(f"Unable to read SOAR settings from {self.filepath}") from exc
        return SOARGlobalConfig()

    def _save_file(self, cfg: SOARGlobalConfig) -> None:
        self.filepath.parent.mkdir(parents=True, exist_ok=True)
        self.filepath.write_text(json.dumps(cfg.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")

    def _save_postgres(self, cfg: SOARGlobalConfig) -> None:
        from soar.iam.db import SessionFactory
        from soar.persistence.models import SoarSystemSetting

        with SessionFactory.begin() as session:
            setting = session.get(SoarSystemSetting, SYSTEM_CONFIG_KEY)
            if setting is None:
                setting = SoarSystemSetting(key=SYSTEM_CONFIG_KEY, value=cfg.to_dict(), version=1)
                session.add(setting)
            else:
                setting.value = cfg.to_dict()
                setting.version += 1

    def get_config(self) -> SOARGlobalConfig:
        if not self._loaded:
            self.config = self._load()
            self._loaded = True
        return self.config

    def update_config(self, new_data: Dict[str, Any]) -> SOARGlobalConfig:
        current_dict = self.get_config().to_dict()
        for section, values in new_data.items():
            if section in current_dict and isinstance(values, dict):
                current_dict[section].update(values)
        updated = SOARGlobalConfig.from_dict(current_dict)
        # Bắt buộc duy trì advisory_only_mode = True vì chưa bật chế độ phá hủy
        updated.agent.advisory_only_mode = True
        if self._use_postgres:
            self._save_postgres(updated)
        else:
            self._save_file(updated)
        self.config = updated
        self._loaded = True
        return updated


# Instance dùng chung
config_manager = ConfigManager()
