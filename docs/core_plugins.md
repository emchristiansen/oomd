# Core plugins

This document groups the plugins as control-flow plugins, detectors, and
actions. The runtime does not enforce the detector and action groups. A
configuration can use a detector as an action or an action as a detector, but
the result is not always useful.

# Control-flow plugins

## continue

### Arguments

    No arguments

### Description

Always returns CONTINUE. It can be used in a detector group or an action chain.

## stop

### Arguments

    No arguments

### Description

Always returns STOP. It can be used in a detector group or an action chain.

# Detectors

## pressure_rising_beyond

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    resource
    threshold
    duration
    fast_fall_ratio=0.85 (optional)

### Description

`cgroup` specifies the parent cgroups to monitor. For example,
`cgroup=system.slice` monitors the cgroups in `system.slice`. `cgroup` supports
comma-separated patterns and wildcard paths. For example:

    cgroup=workload.slice/workload-*.slice,system.slice

Do not put spaces before or after a comma.

The root host can be encoded as "/".

`ruleset_cgroup` is similar to `cgroup` but is relative to the OomdContext's
ruleset cgroup value, if provided. See [`Ruleset Cgroup`](ruleset_cgroup.md) for
details.

`resource` is `io` or `memory`.

CONTINUE if 1m pressure > `threshold` for longer than `duration` && trending
above threshold (10s > `threshold`) && 10s not falling rapidly. STOP
otherwise.

## memory_above

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    threshold (optional)
    threshold_anon (optional)
    duration
    debug=false (optional)

### Description

`cgroup` and `ruleset_cgroup` have the same semantics and features as
`pressure_rising_beyond`.

`threshold` and `threshold_anon` take either an absolute memory amount or a
percentage of total host memory. Either one of these parameters must be
specified. When both are specified, only `threshold_anon` is effective.

An absolute memory amount threshold accepts combinations of K|M|G|T
suffixed components. For example, `1.5M 32K 512` is interpreted as
`1.5 * 2^20 + 32 * 2^10 + 512` bytes. NOTE: FOR BACKWARD COMPATIBILITY, A
BARE NUMBER IS INTERPRETED AS MEGABYTES.

A percentage threshold must be in the format `N%`, where
`0 <= N <= 100`.

If `threshold` is specified, CONTINUE if total memory usage > `threshold`
longer than `duration`, STOP otherwise.

If `threshold_anon` is specified, CONTINUE if anonymous memory usage >
`threshold_anon` longer than `duration`, STOP otherwise.

`debug=true` logs the sampled memory values and threshold state.

## pressure_above

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    resource
    threshold
    duration
    max_sample_gap=0 (optional)

### Description

`cgroup` and `ruleset_cgroup` have the same semantics and features as
`pressure_rising_beyond`.

`resource` is `io` or `memory`.

CONTINUE if 10s pressure > `threshold` longer than `duration` STOP
otherwise.

When `max_sample_gap` is positive, the pressure must be observed throughout
`duration`. If no sample was taken for longer than `max_sample_gap` seconds,
including while the host was suspended, the plugin restarts the duration. If a
pressure file cannot be read, the plugin returns STOP and restarts the
duration. With the default of 0, such gaps are bridged and an unreadable file
counts as zero pressure.

## memory_reclaim

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    duration

### Description

`cgroup` and `ruleset_cgroup` have the same semantics and features as `pressure_rising_beyond`.

CONTINUE if `cgroup`'s memory has been reclaimed in the past `duration` period.
STOP otherwise.

## swap_above_memory_max

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    threshold_pct
    debug=false (optional)

### Description

`cgroup` and `ruleset_cgroup` have the same semantics and features as
`pressure_rising_beyond`.
`threshold_pct` must be a non-negative integer no greater than `INT_MAX`.

For each cgroup, compare `memory.swap.current` with that same cgroup's live
`memory.max`. CONTINUE if at least one finite, positive `memory.max` has swap
strictly greater than `threshold_pct` percent of the limit. STOP otherwise.
Missing, non-positive, and unlimited limits do not match. `debug=true` logs
the sampled operands and a reason for each decision.

## swap_free

### Arguments

    threshold_pct
    swapout_bps_threshold=0 (optional)

### Description
CONTINUE if the percentage of free swap is below `threshold_pct` and the
current swap-out rate is at least `swapout_bps_threshold`. STOP otherwise.

## xattr_glob

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    xattr
    allowlist
    denylist (optional)
    debug=false (optional)

### Description

`cgroup` and `ruleset_cgroup` have the same semantics and features as
`pressure_rising_beyond`.
`xattr` is the cgroup extended attribute to read.
`allowlist` and `denylist` are comma-separated glob pattern lists. Empty
patterns are not valid. Commas are separators and cannot be escaped.
Whitespace is not removed. Each space is part of the pattern.
Patterns use `fnmatch(3)` syntax with no flags. Each pattern is matched against
the complete raw xattr value. Slash characters have no special meaning.
The xattr name must contain 1 to 255 bytes. The xattr value and patterns must
not contain a NUL byte. The two lists can contain at most 256 patterns in
total. Each pattern can contain at most 512 bytes, and all patterns can contain
at most 32 KiB in total. Each comma-separated list can contain at most 64 KiB.

STOP if no target cgroup is selected, if the xattr is missing, if xattr read
fails, if an xattr value is invalid, if an xattr value matches `denylist`, or
if no xattr value matches `allowlist`. An empty `allowlist` denies all values.
CONTINUE if at least one xattr value matches `allowlist` and no xattr value
matches `denylist`.
`debug=true` logs the result for each evaluated cgroup.

## exists

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    negate=false (optional)

### Description

`cgroup` and `ruleset_cgroup` have the same semantics and features as
`pressure_rising_beyond`.

When `negate=false`, return CONTINUE if any configured `cgroup` or
`ruleset_cgroup` pattern resolves to a cgroup. Return STOP otherwise.

When `negate=true`, return CONTINUE if no configured pattern resolves to a
cgroup. Return STOP otherwise.

## kernel_panic

### Arguments

    No arguments

### Description

This plugin triggers a kernel panic. It can help capture memory problems that
disappear after an OOM kill.

Its source is exported for opt-in builds, but the default Meson binary does
not compile or register it. Enabling it in a downstream binary requires a
separate safety review.

## nr_dying_descendants

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    count
    lte=true (optional)
    debug=false (optional)

### Description

`cgroup` and `ruleset_cgroup` have the same semantics and features as
`pressure_rising_beyond`.

`debug=true` logs the matching count.

When `lte` is `true`, if `nr_dying_descendants(cgroup) <= count`, CONTINUE.
STOP otherwise.

When `lte` is `false`, if `nr_dying_descendants(cgroup) > count`, CONTINUE.
STOP otherwise.

## dump_cgroup_overview

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    always=false

### Description
`cgroup` and `ruleset_cgroup` have the same semantics and features as
`pressure_rising_beyond`.

Dumps the system overview for `cgroup` to stderr if memory pressure is
non-negligible.

If `always` is set to `true`, then cgroup overviews will always be printed.

Always returns CONTINUE.


# Actions

## kill_by_memory_size_or_growth

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    recursive=false (optional)
    size_threshold=50 (optional)
    min_growth_ratio=1.25 (optional)
    growing_size_percentile=80 (optional)
    post_action_delay (optional ruleset-delay override)
    dry=false (optional)
    always_continue=false (optional)
    debug=false (optional)
    kernelkill=false (optional)
    reap_memory=true (optional)
    log_kmemalloc_prekill=false (optional)
    bound_cgroup_kill=false (optional)
    bound_admission_xattr (required with bound_cgroup_kill)
    bound_owner_uids (optional)
    bound_detectorgroup_classes (optional, with bound_cgroup_kill)
    dry_detectorgroups (optional)

### Description

`cgroup` specifies the cgroups that oomd considers for killing. For example,
`cgroup=system.slice/*` selects all matching cgroups in `system.slice`.
`cgroup` supports comma-separated patterns and wildcard paths. For example:

    cgroup=workload.slice/workload-*.slice/*,system.slice/*

Do not put spaces before or after a comma.

`ruleset_cgroup` is similar to `cgroup` but is relative to the OomdContext's
ruleset cgroup value, if provided. See [`Ruleset Cgroup`](ruleset_cgroup.md) for
details.

If `recursive` is set, walk down the cgroup tree looking for the best leaf to
kill. Comparisons happen locally, between siblings, using the kill plugin's
specific heuristics. The cgroups listed in `cgroup` are treated as the initial
set of siblings. If you want a cgroup subtree to be killed all together or not
at all, set its memory.oom.group=1. One might express the
example above using `recursive` as

    cgroup=workload.slice/workload-*.slice/,system.slice/
    recursive=true

Note the lack of trailing "*".

The plugin ranks candidates in three phases. It first ranks cgroups whose
current usage is at least `size_threshold` percent of total sibling usage. It
then ranks cgroups that are at or above the configured
`growing_size_percentile` cutoff and whose current-to-average usage ratio is at
least `min_growth_ratio`. It finally ranks all remaining cgroups. Size ranking
uses effective usage, which is current usage minus normalized memory
protection.

After a successful kill, the plugin returns STOP and pauses its action chain.
`post_action_delay` overrides the ruleset delay. If the argument is absent, the
plugin uses the ruleset delay, whose default is 15 seconds. Other rulesets
continue to run. If `always_continue=true`, the plugin returns CONTINUE and
does not apply this delay.

If `dry=true`, the plugin does not send a kill. It logs the target that it would
have killed.

Cgroups that are killed have their `trusted.oomd_kill` and `user.oomd_kill`
xattrs incremented by the reported number of killed processes. Kernel kill mode
can report an estimated number.

Cgroups with `trusted.oomd_prefer` or `user.oomd_prefer` are ranked before
other cgroups. Cgroups with `trusted.oomd_avoid` or `user.oomd_avoid` are ranked
last. A prefer attribute takes precedence over an avoid attribute. oomd checks
the attributes on each candidate at each ranking level. It does not inherit an
attribute from an ancestor.

STOP after a successful kill, or after a selection in dry mode, unless
`always_continue=true`. CONTINUE otherwise.

`debug=true` logs more candidate details. `kernelkill=true` freezes the target
and uses `cgroup.kill` instead of sending signals to each process.
`reap_memory=true` tries to release process memory with `process_mrelease`.
See [process_mrelease](https://lwn.net/Articles/864184/) for details.
`log_kmemalloc_prekill=true` logs `/tmp/oomd_kmemalloc_profiler` after a
successful kill or dry-mode selection.

`bound_cgroup_kill=true` kills each selected cgroup as one whole tree by
writing its `cgroup.kill` through the directory descriptor opened when the
cgroup was selected. It never freezes the tree and never signals, opens or
reaps numeric PIDs (`reap_memory` has no effect), so a recreated cgroup or a
reused PID cannot be reached. It requires
`kernelkill=false`, `recursive=false`, `always_continue=false`,
a `trusted.*` `bound_admission_xattr` and, if given, `post_action_delay` of
at least 15.

A tree is eligible only if all of these hold:

- its cgroup is a systemd `.service` with no child cgroups, owned by root
  and so not delegated: its unprivileged tasks cannot subdivide it, move
  other tasks into it or leave it, so its membership cannot change after it
  is inspected. (A `.scope` or a delegated tree is never eligible.) The
  walk also refuses a descendant named like a unit, a foreign owner, or more
  than 4096 cgroups or 32 levels;
- it carries an admission record in the `bound_admission_xattr` xattr, which
  must be a `trusted.*` name (only root can write one), written by the
  launcher that enrolled it:

      v2 cgroup_id=<inode> uid=<uid> invocation=<32 hex digits> owner=<ref>
         class=<general|io-producer> policy=<store hash> profile=<name>

  (one line). `cgroup_id` must be this cgroup object's inode; `uid` is the
  uid its tasks run as; `owner` names who is accountable for the interrupted
  work; `class` and `profile` name the qualified profile the launcher's root
  step matched, and `policy` the policy that defined it. Any malformed,
  missing, duplicated or unknown field, including an unknown class, makes
  the record invalid and the tree ineligible. The
  unit's invocation id as systemd recorded it on the cgroup
  (`trusted.invocation_id` or `user.invocation_id`) must exist and equal
  `invocation`;
- `uid` is in `bound_owner_uids`, if that comma-separated list is given;
- if the detector group that fired is mapped by
  `bound_detectorgroup_classes`, `class` is the mapped class;
- it has not been killed before.

Ineligible trees are excluded before ranking, so they cannot change which
eligible tree is ranked worst, and are never split or widened. The checks are
repeated on the descriptor after ranking and again immediately before the
write; a tree that fails them, or whose population cannot be read, is
refused. The kill, observation, unresolved and settled log lines name the
admitted owner, cgroup id, task uid and invocation, so the interrupted work
stays attributable after systemd removes the unit and its cgroup.

`oomd-relief-run` is the launcher for this class. It runs one terminal job
as a contained transient service, with these properties:
- no socket to another process: `socket()` is limited to the kernel crypto
  family, and io_uring is refused;
- only the native system-call ABI;
- its own PID namespace, whose PID 1 is the launcher's minimal `--init`
  (the job is its child), with only its own processes in /proc;
- a private network and IPC, only standard pseudo devices and terminals,
  no shared memory or queues, and read-only kernel tunables;
- no new privileges;
- writes only to its working directory and a private /tmp and /var/tmp.
The job's standard streams are a pseudo-terminal or pipes relayed by the
launcher, never the caller's descriptors. So the job cannot ask a service
manager or another broker to start work outside its cgroup. Each relayed
direction is copied independently, so one stalled stream (a job that writes
before it reads, or an unread output) does not stop the others. If a relayed
stream fails (a read or write error, such as a full disk; not a reader
closing its end), the launcher reports it and exits nonzero.

The launcher admits the job from a root `ExecStartPre=+` step only when the
job the manager will execute (the arguments after `--init --` in the
unit's `ExecStart`, read from systemd) and its working directory are exactly the path, argument vector and
directory of a qualified profile in the fixed root policy
`/etc/emergency-relief/policy.json`. The profile's class (`general` or
`io-producer`) goes into the admission. A job matching no profile is not
admitted: it runs, contained, and is never selected. A missing policy, a
policy that is not a root-owned file in the Nix store, or an invalid one
admits nothing.

Before writing `cgroup.kill` the plugin sets `trusted.oomd_bound_kill` to the
kill UUID and refuses the kill if it cannot. If the write fails the marker is
removed. The marker is otherwise permanent, so a marked tree is never selected
again, including by a restarted oomd.

After a kill, the plugin keeps a descriptor of the killed cgroup and observes
that object, not its path, every interval. It logs the disposition, the
object's `memory.current` and the host's full memory and io pressure. The
disposition is one of: removed (its control files are gone with `ENOENT` or
`ENODEV` and its path no longer names it), tasks gone with nothing charged,
tasks gone with memory still charged, still populated, or unknown. No other
tree is selected until at least 15 seconds after the kill and until the
killed tree is removed or has neither tasks nor charge. A tree that is still
populated, still charged or unknown 30 seconds after the kill is logged as
unresolved. The kill is not retried. The same rule applies to a marked tree
found after a restart, and for 15 seconds after it starts the plugin selects
nothing, since a kill by a previous process may still be under observation.

`bound_detectorgroup_classes` is a comma-separated list of
`<detector group>:<class>` entries; the only class that may be required is
`io-producer`, and an unknown class or a malformed entry fails the
configuration. When the detector group that fired the ruleset is mapped, only
trees of that class are eligible for that run; they are ranked by the plugin's
usual ordering among themselves, and if there is none nothing is selected. A
group that is not mapped considers every eligible tree, as before. A ruleset
records the first of its detector groups that fired, so when several fire in
one interval the earliest declared group decides the population; there is
still one action and one kill at a time.

`dry_detectorgroups` is a comma-separated list of detector group names. When
the detector group that fired the ruleset is listed, the plugin acts as if
`dry=true` for that run. This keeps a trigger whose relief is not yet
qualified observation-only while other triggers act.

## kill_by_swap_usage

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    recursive=false (optional)
    threshold=1 (optional)
    post_action_delay (optional ruleset-delay override)
    dry=false (optional)
    always_continue=false (optional)
    debug=false (optional)
    kernelkill=false (optional)
    reap_memory=true (optional)
    log_kmemalloc_prekill=false (optional)
    biased_swap_kill=false (optional)

### Description

The common `BaseKillPlugin` arguments follow the same semantics as
`kill_by_memory_size_or_growth`. The kill preference xattrs also have the same
effect.

`threshold` accepts a byte size or a percentage of total host swap. By default,
the plugin ranks children by total swap use. `biased_swap_kill=true` ranks them
by swap use above the swap share implied by their normalized memory protection.

Cgroups that are killed have their `trusted.oomd_kill` and `user.oomd_kill`
xattrs incremented by the reported number of killed processes.

STOP if killed something (even if dry=true), unless `always_continue`. CONTINUE
otherwise.

## kill_by_pressure

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    recursive=false (optional)
    resource
    post_action_delay (optional ruleset-delay override)
    dry=false (optional)
    always_continue=false (optional)
    debug=false (optional)
    kernelkill=false (optional)
    reap_memory=true (optional)
    log_kmemalloc_prekill=false (optional)

### Description

The common `BaseKillPlugin` arguments follow the same semantics as
`kill_by_memory_size_or_growth`. The kill preference xattrs also have the same
effect.

`resource` is `io` or `memory`.

Kills the child generating the most pressure.

Cgroups that are killed have their `trusted.oomd_kill` and `user.oomd_kill`
xattrs incremented by the reported number of killed processes.

STOP if killed something (even if dry=true), unless `always_continue`. CONTINUE
otherwise.

## kill_by_io_cost

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    recursive=false (optional)
    post_action_delay (optional ruleset-delay override)
    dry=false (optional)
    always_continue=false (optional)
    debug=false (optional)
    kernelkill=false (optional)
    reap_memory=true (optional)
    log_kmemalloc_prekill=false (optional)

### Description

The common `BaseKillPlugin` arguments follow the same semantics as
`kill_by_memory_size_or_growth`. The kill preference xattrs also have the same
effect.

Kills the child generating the most io cost.

Cgroups that are killed have their `trusted.oomd_kill` and `user.oomd_kill`
xattrs incremented by the reported number of killed processes.

STOP if killed something (even if dry=true), unless `always_continue`. CONTINUE
otherwise.

## kill_by_pg_scan

### Arguments

    cgroup (optional)
    ruleset_cgroup (optional)
    recursive=false (optional)
    post_action_delay (optional ruleset-delay override)
    dry=false (optional)
    always_continue=false (optional)
    debug=false (optional)
    kernelkill=false (optional)
    reap_memory=true (optional)
    log_kmemalloc_prekill=false (optional)

### Description

The common `BaseKillPlugin` arguments follow the same semantics as
`kill_by_memory_size_or_growth`. The kill preference xattrs also have the same
effect.

The first call collects a page-scan sample and returns `ASYNC_PAUSED`. The next
call ranks cgroups by the increase in page scans over one event-loop tick. It
only considers cgroups with a positive increase.

Cgroups that are killed have their `trusted.oomd_kill` and `user.oomd_kill`
xattrs incremented by the reported number of killed processes.

STOP if killed something (even if dry=true), unless `always_continue`. CONTINUE
otherwise.
