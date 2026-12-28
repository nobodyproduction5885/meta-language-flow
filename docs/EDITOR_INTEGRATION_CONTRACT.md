# Flow editor integration

The local VS Code extension uses language metadata, a grammar and a language server over standard input and output. Inspect [the extension manifest](../editors/vscode/package.json) before loading the development extension. In a virtual environment containing Flow, run `python scripts/check_editor_contract.py`. The check reads the manifest, grammar and process limits. A live run requires separate [extension host acceptance](EXTENSION_HOST_ACCEPTANCE_CONTRACT.md).

## Process limits

These values describe the runner policy. They do not record a completed host session.

<!-- M11_EXTENSION_HOST_PROCESS_MODEL_START -->
```text
pre_activation_stabilization_seconds=5
owned_monitor_frequency_hz=100
owned_process_observation=job-completion-event-sequence-plus-active-pid-snapshot
owned_endpoint_identity=protocol-current-event-identity-address-port
whole_job_identity_ceiling=48
concurrent_owned_process_ceiling=16
post_activation_identity_allowance=13
initial_flow_launches=1
normal_restart_flow_launches=1
recovery_flow_launches=1
flow_launcher_total=3
venv_runtime_total=3
base_runtime_total=3
console_host_total_ceiling=3
editor_helper_total_ceiling=1
concurrent_flow_server_ceiling=1
concurrent_venv_runtime_ceiling=1
concurrent_base_runtime_ceiling=1
concurrent_console_host_ceiling=1
concurrent_editor_helper_ceiling=1
editor_helper_identity=exact-installed-vscode-or-bundled-ripgrep
new_owned_tcp_listener_ceiling=0
new_owned_udp_listener_ceiling=0
extension_tcp_listener_attempt_ceiling=0
extension_udp_listener_attempt_ceiling=0
unexpected_child_attempt_ceiling=0
```
<!-- M11_EXTENSION_HOST_PROCESS_MODEL_END -->
