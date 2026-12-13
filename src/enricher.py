class AlertEnricher:
    def enrich(self, log_entry, rule):
        # Simulate adding MITRE context and GeoIP
        tags = rule.get('tags', [])
        mitre_techniques = [t for t in tags if t.startswith('attack.t')]
        
        enriched_data = {
            "original_log": log_entry,
            "rule_title": rule.get('title'),
            "mitre_context": mitre_techniques,
            "enrichment": {
                "threat_score": 75,
                "source": "SigmaSentinel-Intelligence"
            }
        }
        
        # Mock GeoIP enrichment if IP is present
        if "src_ip" in log_entry:
            enriched_data["enrichment"]["location"] = "Restricted-Zone-Alpha"
            
        return enriched_data