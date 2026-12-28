#include "aegis_sandbox.h"
#include <cassert>
int main() { assert(aegis_workspace_validate("work/file.txt") == 0); assert(aegis_workspace_validate("../../.env") != 0); assert(aegis_workspace_validate("/etc/passwd") != 0); return 0; }

