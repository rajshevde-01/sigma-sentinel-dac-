# Sigma Sentinel

Sigma Sentinel is a high-performance SOC utility for managing the lifecycle of Sigma rules. It provides a CI/CD-friendly interface to validate rule syntax, simulate detections against log samples, and enrich potential alerts with context.

## Features
- **Rule Validation**: Strict YAML schema validation against official Sigma specifications.
- **Log Simulation**: Test rules against JSON log files to verify detection logic before deployment.
- **MITRE Mapping**: Automatically extracts and validates MITRE ATT&CK techniques.
- **Enrichment**: Integrates with mock Threat Intel sources to append GeoIP and reputation data to alerts.

## Installation
```bash
pip install -r requirements.txt
```

## Usage
### Validate Rules
```bash
python src/cli.py validate --path ./rules/
```

### Run Simulation
```bash
python src/cli.py test --rule ./rules/brute_force.yml --logs ./samples/auth_logs.json
```

## Configuration
Copy `config.example.yaml` to `config.yaml` and update your API keys for enrichment providers.