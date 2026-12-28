#pragma once
#ifdef __cplusplus
extern "C" {
#endif
int aegis_workspace_validate(const char* path);
int aegis_red_button_kill(void);
int aegis_sandbox_install_limits(const char* cgroup_path, unsigned long long memory_bytes, unsigned int pids);
#ifdef __cplusplus
}
#endif

