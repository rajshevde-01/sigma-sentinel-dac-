import yaml
import json
from src.enricher import AlertEnricher

class DetectionEngine:
    def __init__(self):
        self.enricher = AlertEnricher()

    def _evaluate_condition(self, rule_detection, log_entry):
        # Simplified Sigma logic: checks if all keys in 'selection' match log fields
        selection = rule_detection.get('selection', {})
        for key, value in selection.items():
            log_val = log_entry.get(key)
            if isinstance(value, list):
                if log_val not in value:
                    return False
            elif str(log_val) != str(value):
                return False
        return True

    def run_simulation(self, rule_path, log_path):
        with open(rule_path, 'r') as f:
            rule = yaml.safe_load(f)
        with open(log_path, 'r') as f:
            logs = json.load(f)
            if not isinstance(logs, list): logs = [logs]

        matches = []
        for entry in logs:
            if self._evaluate_condition(rule['detection'], entry):
                enriched = self.enricher.enrich(entry, rule)
                matches.append(enriched)
        return matches