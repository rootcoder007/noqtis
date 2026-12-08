<!-- SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception -->
# How a security report is handled

This is the process behind [SECURITY.md](../SECURITY.md). It follows the
response chapter of OSTIF's best-practices guide for open-source projects.
NOQTIS has one maintainer, who does each step below.

## 1. Receive

Reports come in privately through GitHub's private vulnerability
reporting (the Security tab, "Report a vulnerability"). Each report opens
a draft security advisory, which is where the report is tracked from then
on: its discussion, the fix, and the advisory that is published at the
end. Nothing about an open report is discussed in public issues, pull
requests or commit messages before it is published.

## 2. Acknowledge (within 7 days)

The reporter gets a reply within 7 days saying the report was received,
who is handling it, and what happens next.

## 3. Triage

- Reproduce the report on the latest release and on `main`, and write the
  reproducer down as a test that fails.
- Decide whether it is a vulnerability: a way to forge or accept a bad
  signature, recover or leak secret material (including through timing),
  break the integrity of a sealed record or capsule, crash or hang on
  crafted input, or escape the files the command line was given. A bug
  without security impact is moved to a public issue, with the reporter's
  agreement.
- Rate its severity with CVSS in the advisory, and note which versions,
  algorithms, bindings and build options (for example the kernel build)
  it affects.
- Tell the reporter the outcome and the expected timeline.

## 4. Fix

- The fix is prepared in the advisory's private fork, with the test from
  step 3 and a check for the same mistake elsewhere in the code.
- It goes through the same CI as any other change before it is merged:
  tests, sanitizers, fuzzing targets, constant-time checks where they
  apply, and CodeQL.
- The reporter is asked to confirm the fix closes the issue before it is
  published, and is credited in the advisory unless they prefer not to be.

## 5. Publish (within 90 days of the report)

- A CVE is requested through the GitHub advisory, and the fixed release
  is made and signed as every release is (see SECURITY.md).
- Distributions that package NOQTIS can be told shortly before
  publication, with the reporter's agreement, so fixed packages are ready
  when the advisory is public.
- The advisory names the affected and fixed versions and how to update.
  Fixed vulnerabilities are listed at
  <https://github.com/rootcoder007/noqtis/security/advisories>.
- If a fix needs longer than 90 days, the reporter is told why and given
  a new date before the deadline passes.

## Incidents beyond a bug report

- **A release signing key is exposed or lost:** stop releasing with it,
  publish a new key signed by the old one where that is still possible
  (as SECURITY.md describes), say in an advisory which releases the old
  key signed, and re-sign or rebuild them as needed.
- **The build or CI is compromised** (a workflow, an action or a
  dependency it uses): stop releases, find which artifacts could be
  affected from the release records and Sigstore signatures, rebuild them
  from a clean checkout, and publish an advisory.
- **A dependency of a binding has a vulnerability:** update it, and
  publish an advisory when NOQTIS releases shipped the affected version
  in a way that exposes it.
