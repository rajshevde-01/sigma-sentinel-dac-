import yaml
import os
from jsonschema import validate, ValidationError

SIGMA_SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "logsource": {"type": "object"},
        "detection": {"type": "object"},
        "tags": {"type": "array", "items": {"type": "string"}}
    },
    "required": ["title", "logsource", "detection"]
}

class SigmaValidator:
    def validate_file(self, file_path):
        try:
            with open(file_path, 'r') as f:
                data = yaml.safe_load(f)
            validate(instance=data, schema=SIGMA_SCHEMA)
            return {"file": file_path, "valid": True}
        except Exception as e:
            return {"file": file_path, "valid": False, "error": str(e)}

    def validate_path(self, path):
        results = []
        if os.path.isfile(path):
            results.append(self.validate_file(path))
        else:
            for root, _, files in os.walk(path):
                for f in files:
                    if f.endswith(('.yml', '.yaml')):
                        results.append(self.validate_file(os.path.join(root, f)))
        return results