
class MitreMapping:
    def __init__(self):
        # Mapeo de Tácticas a Técnicas
        self.mappings = {
            "TA0003": ["T1003", "T1098"],  # Persistence
            "TA0004": ["T1068", "T1078"],  # Privilege Escalation
            "TA0005": ["T1083", "T1027"],  # Defense Evasion
            "TA0007": ["T1082", "T1071"],  # Discovery
            "TA0009": ["T1213", "T1005"],  # Collection
        }

    def get_techniques(self, tactic_id):
        return self.mappings.get(tactic_id, [])

    def map_tactic_to_technique(self, tactic_id, technique_id):
        if tactic_id in self.mappings:
            return technique_id in self.mappings[tactic_id]
        return False
