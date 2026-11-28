"""
integrations/wazuh/custom_soar_integration.py
Python module alias for custom-soar-integration.py to allow programmatic imports in Python tests.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
from pathlib import Path

_SCRIPT_PATH = Path(__file__).parent / "custom-soar-integration.py"

_loader = importlib.machinery.SourceFileLoader("custom_soar_integration_mod", str(_SCRIPT_PATH))
_spec = importlib.util.spec_from_loader(_loader.name, _loader)
if _spec and _spec.loader:
    _mod = importlib.util.module_from_spec(_spec)
    _loader.exec_module(_mod)

    parse_arguments = _mod.parse_arguments
    read_alert = _mod.read_alert
    generate_headers = _mod.generate_headers
    send_to_soar = _mod.send_to_soar
    main = _mod.main
    DeliveryError = _mod.DeliveryError
    enforce_transport = _mod.enforce_transport
    build_ssl_context = _mod.build_ssl_context
    spool_alert = _mod.spool_alert
    replay_spool = _mod.replay_spool
