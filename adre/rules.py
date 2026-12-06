# Fallback templates only. Runtime analysis infers architecture from the
# observed dependency graph and folder/filename roles, not from these names.

RULES = {
    "layer_rules": {
        "presentation": ["application", "domain", "shared"],
        "application": ["domain", "data", "shared"],
        "domain": ["shared"],
        "data": ["domain", "shared"],
        "shared": ["shared"],
    }
}
