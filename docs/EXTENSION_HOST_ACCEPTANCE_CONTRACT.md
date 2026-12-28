# Extension host acceptance

Review [the host runner](../scripts/run_vscode_extension_host.py) before launch. Use an isolated editor profile, a disposable workspace and a verified local editor installation. Observe the initial language server, its normal restart and recovery. Record the editor version, process ancestry and endpoint observations. Stop on unexpected child creation or network activity. Missing observations leave the result unverified. Follow the [editor contract](EDITOR_INTEGRATION_CONTRACT.md) for static checks.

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
