# Wazuh Manager Custom Integration Guide: SOC-AIsoar-HybridRAG

## Overview
This integration forwards real-time Wazuh security alerts directly to the SOC-AIsoar-HybridRAG platform via `/api/webhook/wazuh`.

## Features
- Native JSON parsing of Wazuh alert files.
- HMAC-SHA256 signature verification.
- Replay protection with strict timestamp freshness windows (`X-SOC-Timestamp`).
- Async background ingestion (`X-SOC-Delivery: async`) into PostgreSQL durable queue.
- Exponential backoff retry on transient network failures.

## Installation on Wazuh Manager

1. Copy the integration scripts to the Wazuh Manager integrations directory:
   ```bash
   sudo cp integrations/wazuh/custom-soar-integration /var/ossec/integrations/custom-soar-integration
   sudo cp integrations/wazuh/custom-soar-integration.py /var/ossec/integrations/custom-soar-integration.py
   sudo chmod 750 /var/ossec/integrations/custom-soar-integration*
   sudo chown root:ossec /var/ossec/integrations/custom-soar-integration*
   ```

2. Configure `/var/ossec/etc/ossec.conf` on the Wazuh Manager:
   ```xml
   <ossec_config>
     <integration>
       <name>custom-soar-integration</name>
       <hook_url>https://<SOAR_TAILNET_NAME_OR_100.x>/api/webhook/wazuh</hook_url>
       <api_key>SAME-VALUE-AS-SOAR_WEBHOOK_TOKEN-AND-SOAR_WEBHOOK_SECRET</api_key>
       <alert_format>json</alert_format>
       <level>7</level>
     </integration>
   </ossec_config>
   ```

   Mission 4N.39 notes:
   - The SOAR API listens on `127.0.0.1:8765` behind Nginx; remote senders must use `https://<soar>/api/webhook/wazuh` (port 443).
     The sender refuses `http://` to any non-loopback host unless `SOAR_ALLOW_PLAINTEXT_HTTP=1`.
   - TLS is always verified. For the lab's self-signed SOAR certificate, copy the SOAR **public** certificate to
     `/var/ossec/etc/soar-ca.pem` (or set `SOAR_CA_FILE`). Never disable verification.
   - The single `api_key` is used both as the bearer token and as the HMAC key, so on SOAR set
     `SOAR_WEBHOOK_TOKEN` and `SOAR_WEBHOOK_SECRET` to the same value, plus `SOAR_WEBHOOK_REQUIRE_TIMESTAMP=true`.
   - Undeliverable alerts are spooled (mode 0600, max 5000 files) in `/var/ossec/logs/soar-spool/` (`SOAR_SPOOL_DIR`).
     Re-send after an outage: `custom-soar-integration.py --replay-spool <api_key> <hook_url>`.
   - Network path and access policy: `docs/infrastructure/tailscale/`.

3. Restart the Wazuh Manager:
   ```bash
   sudo systemctl restart wazuh-manager
   ```

4. Monitor integration logs:
   ```bash
   tail -f /var/ossec/logs/integrations.log
   ```
