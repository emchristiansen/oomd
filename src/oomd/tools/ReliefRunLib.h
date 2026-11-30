/*
 * Copyright (C) 2018-present, Facebook, Inc.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, write to the Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */

#pragma once

#include <sys/types.h>

#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "oomd/plugins/BoundCgroupKill.h"

namespace Oomd {
namespace ReliefRun {

/*
 * oomd-relief-run starts one terminal job as a contained transient system
 * service in relief.slice, the only class `bound_cgroup_kill` treats as
 * eligible. See ReliefRun.cpp for the three steps.
 */

inline constexpr auto kReliefSlice = "relief.slice";
// Needs CAP_SYS_ADMIN to write, so the job cannot forge or alter it
inline constexpr auto kAdmissionXattr = "trusted.emergency_relief";
/*
 * The root policy of qualified workload profiles, fixed by the system
 * deployment (the NixOS module installs it). There is no option, variable
 * or argument that selects another file.
 */
inline constexpr auto kPolicyPath = "/etc/emergency-relief/policy.json";
// Absolute paths when the build sets systemd_run_path and busctl_path
inline constexpr auto kSystemdRun = OOMD_SYSTEMD_RUN_PATH;
inline constexpr auto kBusctl = OOMD_BUSCTL_PATH;

/*
 * The cgroup v2 path (relative to the cgroup2 root, starting with "/") from
 * the contents of /proc/self/cgroup, or nullopt if there is no unified
 * hierarchy entry.
 */
std::optional<std::string> unifiedCgroupPath(const std::string& procSelfCgroup);

// Why @param cgroupPath is not exactly /relief.slice/@param unit, or nullopt
std::optional<std::string> reliefServiceRefusal(
    const std::string& cgroupPath,
    const std::string& unit);

// The last component of @param path
std::string leafName(const std::string& path);

// relief-<command>-<suffix>.service, restricted to unit-name characters
std::string unitName(const std::string& command, const std::string& suffix);

/*
 * True for an owner reference the launcher can record: non-empty, at most
 * 200 characters of [A-Za-z0-9._:/@+-], so it survives unit-file parsing
 * (no specifier, variable or quoting characters).
 */
bool isLauncherOwnerRef(const std::string& owner);

// True for an environment name the job inherits from the caller
bool isPassedEnvName(const std::string& name);

/*
 * Why @param cwd may not be the job's only writable directory, or nullopt.
 * It must be absolute, plain (no whitespace, quotes, backslash, % or $), and
 * neither / nor @param home or an ancestor of it.
 */
std::optional<std::string> cwdRefusal(
    const std::string& cwd,
    const std::string& home);

// What the root step starts
struct StartRequest {
  std::string self;
  std::string unit;
  uid_t uid{0};
  gid_t gid{0};
  std::string owner;
  std::string cwd;
  std::vector<std::string> env;
  bool tty{false};
  std::vector<std::string> job;
};

/*
 * The systemd-run argv for @param request. With a terminal, systemd-run
 * gives the job a new pseudo-terminal and forwards it; otherwise it passes
 * its own standard streams, which the root step makes pipes it relays, so
 * the job never holds the caller's descriptors. The unit's command is
 * `<self> --init -- JOB...`; request.job[0] must be an absolute path.
 */
std::vector<std::string> startArgv(const StartRequest& request);

// The sandbox applied to every job the launcher starts, as unit properties
std::vector<std::string> containmentProperties(const std::string& cwd);

/*
 * One qualified workload: exactly this command, by the store path executed
 * (which is also argv[0]) and its whole argument vector, run in
 * exactly this working directory (its only writable place), with the class
 * it is qualified for. Nothing is a pattern; any other command, argument or
 * directory is not this profile, and a job matching no profile is not
 * admitted.
 */
struct Profile {
  std::string name;
  BoundKill::WorkClass workClass{BoundKill::WorkClass::GENERAL};
  std::string path;
  std::vector<std::string> argv;
  std::string cwd;
};

/*
 * The policy file's text:
 *
 *   {"version": 1, "profiles": [
 *     {"name": "<profile>", "class": "general" | "io-producer",
 *      "path": "/nix/store/...", "argv": ["...", ...], "cwd": "/..."}]}
 *
 * The profiles, or why the text is not a valid policy: any unknown,
 * missing, duplicated or mistyped key, an unknown class, an invalid or
 * repeated profile name, a path outside the store, an empty argv, a cwd that
 * is not a plain absolute directory, a repeated command and directory, or a
 * path naming a generic interpreter or executor. An invalid policy admits
 * nothing.
 */
std::variant<std::string, std::vector<Profile>> parsePolicy(
    const std::string& json);

// The 32-character store hash of @param realPath, a file directly in
// /nix/store, or nullopt
std::optional<std::string> policyIdOfStorePath(const std::string& realPath);

// The command the manager starts for a service
struct ExecCommand {
  std::string path;
  std::vector<std::string> argv;
};

/*
 * The single ExecStart command from `busctl --json=short get-property ...
 * org.freedesktop.systemd1.Service ExecStart`, or why there is not exactly
 * one well-formed command.
 */
std::variant<std::string, ExecCommand> parseExecStart(const std::string& json);

// The string value of a `busctl --json=short get-property` reply of type s
std::optional<std::string> parseStringProperty(const std::string& json);

// The manager's D-Bus object path for @param unit
std::string unitObjectPath(const std::string& unit);

/*
 * The job argv from the manager's ExecStart, which the launcher always
 * writes as `<self> --init -- JOB...` (the launcher's minimal PID 1 for the
 * job's PID namespace), or nullopt if the command is anything else.
 */
std::optional<std::vector<std::string>> jobOfExecStart(
    const ExecCommand& command,
    const std::string& self);

// The profile @param job (its whole argv) run in @param cwd is exactly, or
// nullptr
const Profile* matchProfile(
    const std::vector<Profile>& profiles,
    const std::vector<std::string>& job,
    const std::string& cwd);

// The caller's standard streams, as the relay sees them
struct CallerStreams {
  int in;
  int out;
  int err;
};

// How a relay ended
struct RelayOutcome {
  // The program's exit status (128 + signal if it was killed)
  int status;
  /*
   * Each copy that failed, as "<what it was doing>: <reason>": a read, write
   * or wait that failed, so the caller's input or the job's output was not
   * all delivered. A peer that closed its end (the caller's reader going
   * away, or the job no longer reading its input) is not a failure.
   */
  std::vector<std::string> failures;
};

// The launcher's exit status: the program's, or 1 if the program succeeded
// but a stream failed.
int exitStatus(const RelayOutcome& outcome);

/*
 * Runs @param args (systemd-run --pipe) with its standard streams on pipes
 * this process owns, and copies between those pipes and @param caller until
 * the job's output ends and the program has exited. The job therefore holds
 * only those pipes, never the caller's descriptors (which may be sockets or
 * other transports).
 *
 * Each direction (caller in -> job, job out -> caller out, job err -> caller
 * err) has its own copier thread, so a stalled direction only applies
 * backpressure to itself, as with a direct connection: a job that writes
 * before it reads, a caller that writes before it reads, and a slow reader
 * of one stream never stall the others. Each copy reads at most 64 KiB and
 * writes all of it before reading more; writes to one shared output file
 * (">file 2>&1") are serialized by the kernel. Nothing is retried or
 * replayed. End of input closes the job's stdin; if the job stops reading,
 * input stops, and input the job never read (its pipe's buffer and at most
 * one read) is dropped, as with a pipe straight to the job; if the caller's
 * reader goes away, the job's stream is closed so it sees a broken pipe as
 * it would have.
 *
 * Returns how it ended, or the reason the program could not be started.
 */
std::variant<std::string, RelayOutcome> relay(
    const std::vector<std::string>& args,
    CallerStreams caller);

} // namespace ReliefRun
} // namespace Oomd
