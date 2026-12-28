from pathlib import Path
import yaml
REQUIRED = {"gates", "limits", "egress", "red_button"}
def load_policy(path: str | Path) -> dict: return yaml.safe_load(Path(path).read_text(encoding="utf-8"))
def validate_policy(policy: dict) -> None:
    if not isinstance(policy, dict) or not REQUIRED.issubset(policy): raise ValueError("policy must define all fail-closed sections")
    limits = policy["limits"]
    if limits.get("max_payload_bytes") != 262144 or limits.get("context_window_tokens") != 128000: raise ValueError("unsafe ingress limits")
    if policy["egress"].get("default_deny") is not True: raise ValueError("egress must default deny")

