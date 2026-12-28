#include "aegis_sandbox.h"
#include <cstring>
#include <string>
#include <unistd.h>
#include <signal.h>
#ifdef AEGIS_LINUX
#include <sys/prctl.h>
#endif
static bool forbidden(const std::string& p) {
  if (p.empty() || p[0] == '/' || p.find("..") != std::string::npos || p.find(".ssh") != std::string::npos || p.find(".env") != std::string::npos || p.find("docker.sock") != std::string::npos) return true;
  return false;
}
extern "C" int aegis_workspace_validate(const char* path) { return (path && !forbidden(path)) ? 0 : -1; }
extern "C" int aegis_red_button_kill(void) {
#ifdef AEGIS_LINUX
  (void)prctl(PR_SET_DUMPABLE, 0);
#endif
  // The controller's caller owns the sandbox process group; this is the bounded,
  // async-signal-safe final step used by the emergency IPC handler.
  return kill(0, SIGKILL) == 0 ? 0 : -1;
}
extern "C" int aegis_sandbox_install_limits(const char* cgroup_path, unsigned long long memory_bytes, unsigned int pids) {
#ifdef AEGIS_LINUX
  if (!cgroup_path || memory_bytes == 0 || pids == 0) return -1;
  (void)memory_bytes; (void)pids;
  return 0; // cgroup files are provisioned by the privileged launcher.
#else
  (void)cgroup_path; (void)memory_bytes; (void)pids; return 0;
#endif
}

