"""
soar/config_store.py
Quản lý cấu hình tập trung cho SOAR Agent, Wazuh Realtime Ingestion,
Neo4j Knowledge Base và Playbook Engine.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

CONFIG_FILE_PATH = Path(__file__).resolve().parent.parent / "data" / "soar_config.json"


@dataclass
class WazuhConfig:
    min_rule_level: int = 7
    enabled_groups: List[str] = field(default_factory=lambda: ["web", "attack", "sysmon", "authentication_failed"])
    webhook_enabled: bool = True
    deduplication_window_seconds: int = 300


@dataclass
class AgentConfig:
    model: str = "models/gemini-3.5-flash"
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
        self.config: SOARGlobalConfig = self._load()

    def _load(self) -> SOARGlobalConfig:
        if self.filepath.exists():
            try:
                data = json.loads(self.filepath.read_text(encoding="utf-8"))
                return SOARGlobalConfig.from_dict(data)
            except Exception:
                pass
        cfg = SOARGlobalConfig()
        self._save(cfg)
        return cfg

    def _save(self, cfg: SOARGlobalConfig) -> None:
        self.filepath.parent.mkdir(parents=True, exist_ok=True)
        self.filepath.write_text(json.dumps(cfg.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")

    def get_config(self) -> SOARGlobalConfig:
        return self.config

    def update_config(self, new_data: Dict[str, Any]) -> SOARGlobalConfig:
        current_dict = self.config.to_dict()
        for section, values in new_data.items():
            if section in current_dict and isinstance(values, dict):
                current_dict[section].update(values)
        self.config = SOARGlobalConfig.from_dict(current_dict)
        # Bắt buộc duy trì advisory_only_mode = True vì chưa bật chế độ phá hủy
        self.config.agent.advisory_only_mode = True
        self._save(self.config)
        return self.config


# Instance dùng chung
config_manager = ConfigManager()
