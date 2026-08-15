# 4. Threat Model & Security Considerations

* **Path Traversal Defense**: All input and output directories passed via CLI or API are normalized using `pathlib.Path.resolve()` to prevent relative traversal (`../../etc/passwd`).
* **Denial of Service (Resource Exhaustion)**: File size caps (10MB limit per payload) and standard-library streaming prevent memory exhaustion during processing.
* **State Tampering & Drift**: Strict canonical serialization (deterministic key sorting, fixed whitespace delimiters) ensures audit records cannot be silently modified without altering cryptographic checksums.
* **Zero External Network Dependencies**: The engine operates purely on local files without external cloud APIs, databases, or microservice buses, maintaining an air-gapped security boundary.
