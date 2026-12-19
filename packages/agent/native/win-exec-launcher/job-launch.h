#pragma once

// `--job` mode: runs .\wrapper.cmd from the current directory (the job dir) in a
// console that has no window, and exits with its exit code. See job-launch.cpp.
int RunJobLaunch();
