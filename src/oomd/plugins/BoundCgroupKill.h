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

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

#include "oomd/util/Fs.h"

namespace Oomd {
namespace BoundKill {

/*
 * Membership verdict for a candidate tree under `bound_cgroup_kill`.
 *
 * A tree is ELIGIBLE only when its root is a systemd service (the only unit
 * type whose processes the manager starts, and so can sandbox), every
 * descendant cgroup has the root's owner, and no descendant is itself named
 * like a systemd unit (which would mean a nested, separately managed unit
 * such as a user manager or container). Every other outcome refuses the tree
 * as a whole; nothing is ever split off or widened. The plugin additionally
 * requires a custodian-owned, undivided tree and a trusted admission.
 */
enum class TreeVerdict {
  ELIGIBLE,
  // The root is not a `.service` unit cgroup
  UNTYPED_ROOT,
  // A descendant is named like a separately managed systemd unit
  NESTED_UNIT,
  // A descendant has a different owner than the root
  FOREIGN_OWNER,
  // The tree exceeds the inspection bound, so its membership is unknown
  TOO_LARGE,
  // Some part of the tree could not be read, so its membership is unknown
  UNREADABLE,
};

const char* toString(TreeVerdict verdict);

struct TreeReport {
  TreeVerdict verdict{TreeVerdict::UNREADABLE};
  // Human readable reason naming the offending descendant, if any
  std::string detail;
  // Identity of the root object, valid when verdict != UNREADABLE for root
  uint64_t rootId{0};
  uid_t rootOwner{0};
  size_t cgroupCount{0};
};

// Bounds on the walk; a larger tree is refused as TOO_LARGE.
inline constexpr size_t kMaxTreeCgroups = 4096;
inline constexpr size_t kMaxTreeDepth = 32;

/*
 * True when @param name ends in a systemd unit-type suffix, e.g. `.service`,
 * `.scope` or `.slice`.
 */
bool isUnitCgroupName(const std::string& name);

/*
 * Inspect the cgroup tree rooted at @param root, whose directory name is
 * @param rootName, entirely through descriptors opened from @param root, so a
 * path reused by a new cgroup cannot be confused with this object.
 */
TreeReport inspectTree(const Fs::DirFd& root, const std::string& rootName);

/*
 * The work class of the qualified profile the launcher's root step matched.
 * Only the root step sets it, from its fixed policy file and the manager's
 * own record of the unit's command and working directory; the job's owner
 * text cannot. A job matching no profile is not admitted at all.
 *
 *   general      a qualified profile eligible for memory relief
 *   io-producer  a qualified profile that produces I/O, eligible for memory
 *                and I/O relief
 *
 * A detector group mapped to a class by `bound_detectorgroup_classes`
 * considers only trees of that class; every other group considers all
 * admitted trees.
 */
enum class WorkClass { GENERAL, IO_PRODUCER };

const char* toString(WorkClass workClass);

// nullopt for anything but `general` or `io-producer`
std::optional<WorkClass> parseWorkClass(const std::string& str);

/*
 * The admission record a launcher writes on a service it enrols, as the
 * value of the configured `bound_admission_xattr`:
 *
 *   v2 cgroup_id=<inode> uid=<uid> invocation=<32 hex> owner=<reference>
 *      class=<general|io-producer> policy=<store hash> profile=<name>
 *
 * (on one line). It binds the admission to one cgroup object, its owner and
 * the unit invocation, names who is accountable for the interrupted work,
 * and records the qualified profile, its class and the policy that
 * established them. Fields are separated by single spaces and may appear in
 * any order after `v2`; `owner` must be non-empty and contain no whitespace.
 */
struct Admission {
  uint64_t cgroupId{0};
  uid_t uid{0};
  std::string invocation;
  std::string owner;
  WorkClass workClass{WorkClass::GENERAL};
  std::string policy;
  std::string profile;
};

// nullopt for any malformed, duplicated, missing or unknown field
std::optional<Admission> parseAdmission(const std::string& record);

// `owner=<ref> cgroup_id=<inode> task_uid=<uid> invocation=<id>
//  class=<class> policy=<hash> profile=<name>`, for logs
std::string describe(const Admission& admission);

// The record text for @param admission; parseAdmission accepts it back.
std::string formatAdmission(const Admission& admission);

// True for a non-empty printable reference without whitespace
bool isValidOwnerRef(const std::string& owner);

// True for 32 lowercase hex digits, as systemd prints an invocation id
bool isInvocationId(const std::string& str);

// True for a Nix store path hash: 32 characters of Nix's base32 alphabet
bool isPolicyId(const std::string& str);

// True for a profile name: 1-64 characters of [a-z0-9-], not starting with -
bool isProfileName(const std::string& str);

} // namespace BoundKill
} // namespace Oomd
