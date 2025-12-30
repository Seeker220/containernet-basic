import logging
import json
import time
import os

logger = logging.getLogger(__name__)

class AlertManager:
    def __init__(self, alert_file='alerts.json'):
        self.alert_file = alert_file
        # Ensure file exists
        if not os.path.exists(self.alert_file):
            with open(self.alert_file, 'w') as f:
                f.write('')

    def log_alert(self, flow_key, score, threshold, details=""):
        """
        Log an alert for a specific flow.
        """
        alert = {
            "timestamp": time.time(),
            "flow": {
                "src_ip": flow_key[0],
                "dst_ip": flow_key[1],
                "src_port": flow_key[2],
                "dst_port": flow_key[3],
                "proto": flow_key[4]
            },
            "score": score,
            "threshold": threshold,
            "details": details
        }
        
        # 1. Log to Console
        logger.critical(f"ALERT! Flow {flow_key[0]}:{flow_key[2]} -> {flow_key[1]}:{flow_key[3]} | Score: {score:.4f} > {threshold}")
        
        # 2. Append to JSON file (Line delimited JSON for streaming apps)
        try:
            with open(self.alert_file, 'a') as f:
                f.write(json.dumps(alert) + "\n")
        except Exception as e:
            logger.error(f"Failed to write alert to file: {e}")

    def send_webhook(self, alert):
        # Placeholder for future integration (e.g., Slack/PagerDuty)
        pass
