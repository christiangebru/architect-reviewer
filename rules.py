RULES = {
    "required_dirs": ["services", "routes", "models"],

    "forbidden_files": ["main_logic.py"],

    "no_root_logic_files": ["utils.py"],

    # NEW: architecture dependency rules
    "layer_rules": {
        "routes": ["services"],      # routes can only import services
        "services": ["models"],      # services can only import models
        "models": []                 # models must not import anything internal
    }
}