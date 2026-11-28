"""
soar.wazuh_indexer — Wazuh Indexer pull (Path A, Mission 4N.40).

SOAR (Ubuntu, tag:soar) → Tailscale → Wazuh Indexer HTTPS :9200 → client read-only → durable queue.
Tách biệt với Wazuh Manager API (soar/edr/wazuh_client.py, :55000). TẮT mặc định (WAZUH_PULL_ENABLED).
"""

from .config import IndexerConfig, IndexerConfigError, load_config

__all__ = ["IndexerConfig", "IndexerConfigError", "load_config"]
