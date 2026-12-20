"""Check method/path coverage in both directions, including chained Axum routes."""
from pathlib import Path
import re
import yaml
from openapi_spec_validator import validate

spec = yaml.safe_load(Path("docs/openapi.yaml").read_text())
validate(spec)
router = Path("crates/vault-api/src/rest.rs").read_text()
routes = re.findall(r'\.route\(\s*"([^"]+)"\s*,\s*((?:\.?\w+\(\w+\)\s*)+),?\s*\)', router)
if not routes or len(routes) != router.count(".route("):
    raise SystemExit("Unrecognized Axum route declaration. Update check-openapi.py.")
actual = {(path, method) for path, chain in routes for method in re.findall(r"(\w+)\(", chain)}
documented = {(path, method) for path, item in spec["paths"].items()
              for method in item if method in "get put post patch delete head options trace".split()}
if actual != documented:
    raise SystemExit(f"Missing {actual - documented}, obsolete {documented - actual}")
print(f"Verified {len(actual)} REST operations.")
