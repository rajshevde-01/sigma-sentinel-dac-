import pytest
from src.validator import SigmaValidator
from src.engine import DetectionEngine
import os
import json
import yaml

def test_validator_valid_rule(tmp_path):
    rule_file = tmp_path / "test_rule.yml"
    rule_content = {
        "title": "Suspicious Process",
        "logsource": {"product": "windows"},
        "detection": {"selection": {"Image": "cmd.exe"}}
    }
    rule_file.write_text(yaml.dump(rule_content))
    
    validator = SigmaValidator()
    result = validator.validate_file(str(rule_file))
    assert result["valid"] is True

def test_engine_match(tmp_path):
    rule_file = tmp_path / "rule.yml"
    log_file = tmp_path / "logs.json"
    
    rule_content = {
        "title": "SSH Login",
        "logsource": {"product": "linux"},
        "detection": {"selection": {"event_id": 100}}
    }
    log_content = [{"event_id": 100, "user": "root"}]
    
    rule_file.write_text(yaml.dump(rule_content))
    log_file.write_text(json.dumps(log_content))
    
    engine = DetectionEngine()
    matches = engine.run_simulation(str(rule_file), str(log_file))
    assert len(matches) == 1
    assert matches[0]["rule_title"] == "SSH Login"