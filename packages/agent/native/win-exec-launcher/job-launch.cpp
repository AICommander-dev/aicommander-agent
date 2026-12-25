// `--job` mode of the signed launcher: starts a detached job's wrapper.cmd in a
// windowless console.
//
// Why a console at all: wrapper.cmd redirects its own output into the job log,
// and child processes only inherit that redirection when the cmd running the
// wrapper owns a console (see job-scripts.ts). CREATE_NO_WINDOW gives it one
// that is never shown, so Windows jobs run as invisibly as POSIX jobs.
//
// stdin/stdout/stderr are NUL: a command that reads stdin gets EOF instead of
// blocking forever on hidden console input (parity with POSIX /dev/null). Only
// the NUL handles are inheritable (PROC_THREAD_ATTRIBUTE_HANDLE_LIST), so no
// other handle of this process leaks into the job tree.
//
// Once cmd starts, its pid is written as ASCII decimal + "\n" to this
// process's own stdout (the agent's pipe; cmd's handles stay NUL). The agent
// records that wrapper pid, not this launcher's, so an upgrade that kills
// launchers by image name leaves the job tracked and cancellable. This process
// then waits for cmd and exits with its exit code.
#define NOMINMAX
#include <windows.h>

#include <cstring>
#include <initializer_list>
#include <string>
#include <vector>

#include "job-launch.h"

namespace {

void Fail(const char* message) {
  DWORD written = 0;
  HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
  if (err != nullptr && err != INVALID_HANDLE_VALUE) {
    WriteFile(err, message, static_cast<DWORD>(strlen(message)), &written, nullptr);
    WriteFile(err, "\r\n", 2, &written, nullptr);
  }
}

void ReportPid(DWORD pid) {
  HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
  if (out == nullptr || out == INVALID_HANDLE_VALUE) return;
  char buf[16];
  int len = 0;
  char digits[12];
  int n = 0;
  do {
    digits[n++] = static_cast<char>('0' + pid % 10);
    pid /= 10;
  } while (pid != 0);
  while (n > 0) buf[len++] = digits[--n];
  buf[len++] = '\n';
  DWORD written = 0;
  WriteFile(out, buf, static_cast<DWORD>(len), &written, nullptr);
  FlushFileBuffers(out);
  // The agent reads one line; closing tells it nothing else is coming.
  CloseHandle(out);
  SetStdHandle(STD_OUTPUT_HANDLE, INVALID_HANDLE_VALUE);
}

HANDLE OpenNul(DWORD access) {
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;
  return CreateFileW(L"NUL", access, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL, nullptr);
}

std::wstring SystemCmdPath() {
  wchar_t dir[MAX_PATH];
  const UINT len = GetSystemDirectoryW(dir, MAX_PATH);
  if (len == 0 || len >= MAX_PATH) return std::wstring();
  return std::wstring(dir, len) + L"\\cmd.exe";
}

struct Handles {
  HANDLE in = INVALID_HANDLE_VALUE;
  HANDLE out = INVALID_HANDLE_VALUE;
  HANDLE err = INVALID_HANDLE_VALUE;
  ~Handles() {
    for (HANDLE h : {in, out, err}) {
      if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
  }
};

}  // namespace

int RunJobLaunch() {
  const std::wstring cmd = SystemCmdPath();
  if (cmd.empty()) {
    Fail("job launch: cannot resolve the system directory");
    return 1;
  }
  Handles nul;
  nul.in = OpenNul(GENERIC_READ);
  nul.out = OpenNul(GENERIC_WRITE);
  nul.err = OpenNul(GENERIC_WRITE);
  if (nul.in == INVALID_HANDLE_VALUE || nul.out == INVALID_HANDLE_VALUE ||
      nul.err == INVALID_HANDLE_VALUE) {
    Fail("job launch: cannot open NUL");
    return 1;
  }

  SIZE_T attr_size = 0;
  InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
  std::vector<unsigned char> attr_buf(attr_size);
  auto attrs = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buf.data());
  if (attr_size == 0 || !InitializeProcThreadAttributeList(attrs, 1, 0, &attr_size)) {
    Fail("job launch: cannot initialise the attribute list");
    return 1;
  }
  HANDLE inherit[3] = {nul.in, nul.out, nul.err};
  if (!UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit,
                                 sizeof(inherit), nullptr, nullptr)) {
    DeleteProcThreadAttributeList(attrs);
    Fail("job launch: cannot restrict inherited handles");
    return 1;
  }

  STARTUPINFOEXW si{};
  si.StartupInfo.cb = sizeof(si);
  si.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
  si.StartupInfo.wShowWindow = SW_HIDE;
  si.StartupInfo.hStdInput = nul.in;
  si.StartupInfo.hStdOutput = nul.out;
  si.StartupInfo.hStdError = nul.err;
  si.lpAttributeList = attrs;

  // CreateProcessW may write to the command-line buffer, so it must be mutable.
  std::wstring line = L"cmd /d /s /c .\\wrapper.cmd";
  std::vector<wchar_t> mutable_line(line.begin(), line.end());
  mutable_line.push_back(L'\0');

  PROCESS_INFORMATION pi{};
  const BOOL ok = CreateProcessW(
      cmd.c_str(), mutable_line.data(), nullptr, nullptr, TRUE,
      CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_DEFAULT_ERROR_MODE |
          EXTENDED_STARTUPINFO_PRESENT,
      nullptr, nullptr, &si.StartupInfo, &pi);
  DeleteProcThreadAttributeList(attrs);
  if (!ok) {
    Fail("job launch: cannot start cmd.exe");
    return 1;
  }
  CloseHandle(pi.hThread);
  ReportPid(pi.dwProcessId);
  WaitForSingleObject(pi.hProcess, INFINITE);
  DWORD code = 1;
  if (!GetExitCodeProcess(pi.hProcess, &code)) code = 1;
  CloseHandle(pi.hProcess);
  return static_cast<int>(code);
}
