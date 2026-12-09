#!/usr/bin/env python3
"""
Remediate Go CVE across multiple branches.

Handles:
- Repository setup and branch management
- Go version compatibility checks
- Fork lookup and selection
- Fix application (go get or go mod replace)
- Git commits
"""

import argparse
import json
import os
import re
import subprocess
import sys
import yaml
from pathlib import Path


# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def run(cmd, cwd=None):
    """Execute shell command and return (success, stdout, stderr)."""
    result = subprocess.run(
        cmd, shell=True, cwd=cwd, capture_output=True, text=True
    )
    return result.returncode == 0, result.stdout.strip(), result.stderr.strip()


def compare_versions(v1, v2):
    """
    Compare Go versions (major.minor only).
    Returns: -1 if v1 < v2, 0 if equal, 1 if v1 > v2
    """
    def parse(v):
        parts = v.split(".")
        return (int(parts[0]), int(parts[1]) if len(parts) > 1 else 0)

    p1 = parse(v1)
    p2 = parse(v2)

    if p1 < p2:
        return -1
    elif p1 > p2:
        return 1
    return 0


# ============================================================================
# REPOSITORY SETUP AND AUTOMATION
# ============================================================================

def is_github_url(url_string):
    """Check if string is a GitHub URL."""
    # Clean URL patterns
    if url_string.startswith(('http://', 'https://', 'git@')):
        return 'github.com' in url_string
    # Simple pattern: github.com/org/repo
    if 'github.com/' in url_string:
        return True
    return False


def extract_repo_info_from_url(url_string):
    """
    Extract org and repo name from GitHub URL.

    Examples:
      - github.com/openshift/installer → (openshift, installer)
      - https://github.com/openshift/installer → (openshift, installer)
      - git@github.com:openshift/installer.git → (openshift, installer)

    Returns: (org, repo_name, clean_url) or (None, None, None)
    """
    # Remove https:// or http:// prefix
    clean_url = url_string.replace('https://', '').replace('http://', '')

    # Handle git@ format
    if clean_url.startswith('git@'):
        clean_url = clean_url.replace('git@', '').replace(':', '/')

    # Remove .git suffix if present
    if clean_url.endswith('.git'):
        clean_url = clean_url[:-4]

    # Extract org and repo name from URL (e.g., github.com/openshift/installer)
    url_parts = clean_url.split('/')
    if len(url_parts) >= 3 and 'github.com' in url_parts[0]:
        org = url_parts[1]
        repo_name = url_parts[2]
        return org, repo_name, clean_url

    return None, None, None


def parse_repo_input(repo_string, github_org=None):
    """
    Parse --repo input with smart fallback logic.

    Format detection with smart fallback:
      1. If URL (github.com/org/repo):
         - Check if ./repo directory exists
         - If exists → use as local path (fallback)
         - If not → clone mode
      2. If local path → use directly

    Returns:
      - For local path: {'type': 'local', 'path': Path}
      - For URL (needs clone): {'type': 'clone', 'upstream_url': str,
                                'org': str, 'repo_name': str}
    """
    # Check if it's a GitHub URL
    if is_github_url(repo_string):
        org, repo_name, clean_url = extract_repo_info_from_url(repo_string)

        if not org or not repo_name:
            # Failed to parse URL
            return {
                'type': 'error',
                'error': f"Could not parse GitHub URL: {repo_string}"
            }

        # Smart fallback: check if directory already exists locally
        local_path = Path.cwd() / repo_name

        if local_path.exists() and local_path.is_dir():
            # Directory exists - use as local path (smart fallback)
            print(f"[INFO] Directory '{repo_name}' exists, using as local repository", file=sys.stderr)
            return {
                'type': 'local',
                'path': local_path,
                'fallback': True  # Indicates this was a URL that fell back to local
            }
        else:
            # Need to clone
            return {
                'type': 'clone',
                'upstream_url': clean_url,
                'org': org,
                'repo_name': repo_name
            }

    # Otherwise, treat as local path
    return {
        'type': 'local',
        'path': Path(repo_string),
        'fallback': False
    }


def check_github_auth():
    """
    Verify GitHub authentication is available via environment variables.

    Required:
      - GITHUB_TOKEN: For authentication
      - GITHUB_ORG: GitHub username/organization (defaults to 'openshift-sustaining')

    Returns: (github_org, error)
      - github_org: The GitHub username/org (defaults to 'openshift-sustaining')
      - error: Error message if setup is incomplete
    """
    github_token = os.getenv("GITHUB_TOKEN")
    github_org = os.getenv("GITHUB_ORG") or "openshift-sustaining"  # Default to openshift-sustaining if not set or empty

    errors = []

    if not github_token:
        errors.append(
            "GITHUB_TOKEN environment variable not set.\n"
            "  Set it with: export GITHUB_TOKEN=ghp_xxxxxxxxxxxxx\n"
            "  Create token at: https://github.com/settings/tokens"
        )

    if errors:
        return None, "\n\n".join(errors)

    # Verify gh CLI is available
    success, _, stderr = run("gh --version")
    if not success:
        return None, (
            "GitHub CLI (gh) is not installed.\n"
            "Please install it: https://cli.github.com/manual/installation"
        )

    print(f"[INFO] Using GITHUB_TOKEN for authentication", file=sys.stderr)
    print(f"[INFO] Using GITHUB_ORG={github_org} for fork creation", file=sys.stderr)
    return github_org, None


def ensure_fork_exists(upstream_org, repo_name, github_org):
    """
    Check if fork exists, create if missing.

    Args:
        upstream_org: Original repository organization (e.g., 'openshift')
        repo_name: Repository name (e.g., 'hypershift')
        github_org: GitHub username or organization (e.g., 'openshift-sustaining' or 'sunku5494')

    Fork Naming Convention:
        - For 'openshift-sustaining': {upstream_org}--{repo_name}
          Example: openshift/hypershift -> openshift-sustaining/openshift--hypershift
        - For personal accounts: {repo_name}
          Example: openshift/hypershift -> sunku5494/hypershift

    Returns: (fork_url, was_created, error)
    """
    # Detect if this is openshift-sustaining org (use naming convention)
    is_sustaining_org = (github_org == "openshift-sustaining")

    if is_sustaining_org:
        # Organization fork with naming convention
        fork_repo_name = f"{upstream_org}--{repo_name}"
        fork_url = f"github.com/{github_org}/{fork_repo_name}"
        check_cmd = f"gh repo view {github_org}/{fork_repo_name}"
        target_desc = f"{github_org} organization"
    else:
        # Personal fork
        fork_repo_name = repo_name
        fork_url = f"github.com/{github_org}/{repo_name}"
        check_cmd = f"gh repo view {github_org}/{repo_name}"
        target_desc = f"{github_org}'s account"

    # Check if fork already exists
    success, _, _ = run(check_cmd)

    if success:
        print(f"[SKIP] Fork already exists: {fork_url}", file=sys.stderr)
        print(f"       No action needed - using existing fork", file=sys.stderr)
        return fork_url, False, None

    # Fork doesn't exist, create it
    print(f"[ACTION] Creating fork of {upstream_org}/{repo_name} in {target_desc}...", file=sys.stderr)

    if is_sustaining_org:
        fork_cmd = f"gh repo fork {upstream_org}/{repo_name} --org {github_org} --clone=false"
    else:
        fork_cmd = f"gh repo fork {upstream_org}/{repo_name} --clone=false"

    success, stdout, stderr = run(fork_cmd)

    if not success:
        return None, False, f"Failed to create fork: {stderr}"

    print(f"[SUCCESS] Fork created: {fork_url}", file=sys.stderr)
    return fork_url, True, None


def clone_repository(upstream_url, repo_name, fork_url=None):
    """
    Clone repository to current directory (idempotent).

    Args:
        upstream_url: Original repository URL (for reference)
        repo_name: Simple repository name for local directory (e.g., 'hypershift')
        fork_url: Optional fork URL to clone from instead of upstream
                  (e.g., 'github.com/openshift-sustaining/openshift--hypershift')

    When fork_url is provided:
      - Clones FROM the fork (not upstream)
      - Local directory uses simple repo_name (e.g., ./hypershift)
      - origin remote will point to fork after clone

    Returns: (local_path, was_cloned, error)
    """
    # Derive destination path in current directory (always use simple repo_name)
    dest_path = Path.cwd() / repo_name

    # Check if already cloned
    if dest_path.exists() and dest_path.is_dir():
        print(f"[SKIP] Repository already cloned at: {dest_path}", file=sys.stderr)
        print(f"       No action needed - using existing clone", file=sys.stderr)
        return dest_path, False, None

    # Determine clone source: fork if provided, otherwise upstream
    clone_source = fork_url if fork_url else upstream_url

    # Clone the repository
    print(f"[ACTION] Cloning from {clone_source} to {dest_path}...", file=sys.stderr)

    # Ensure we use https:// prefix for git clone
    clone_url = clone_source
    if not clone_url.startswith(('http://', 'https://', 'git@')):
        clone_url = f"https://{clone_source}"

    clone_cmd = f"git clone {clone_url} {dest_path}"
    success, stdout, stderr = run(clone_cmd)

    if not success:
        return None, False, f"Failed to clone repository: {stderr}"

    print(f"[SUCCESS] Repository cloned to: {dest_path}", file=sys.stderr)
    return dest_path, True, None


def setup_git_remotes(repo_path, upstream_url, fork_url):
    """
    Configure git remotes (idempotent - checks before adding).

    Steps:
      1. cd {repo_path}
      2. Check if 'upstream' remote exists (git remote)
         - If not exists: git remote add upstream {upstream_url}
         - If exists: verify URL matches, skip if correct
      3. Check if 'origin' remote exists (git remote)
         - If not exists: git remote add origin {fork_url}
         - If exists: verify URL matches, skip if correct
      4. Verify final remote configuration

    Returns: (success, error)
    """
    # Get current remotes
    success, stdout, stderr = run("git remote -v", repo_path)
    if not success:
        return False, f"Failed to get git remotes: {stderr}"

    remotes = stdout.lower()

    # Ensure URLs have https:// prefix
    upstream_clone_url = upstream_url if upstream_url.startswith(('http://', 'https://', 'git@')) else f"https://{upstream_url}"
    fork_clone_url = fork_url if fork_url.startswith(('http://', 'https://', 'git@')) else f"https://{fork_url}"

    remotes_added = []
    remotes_skipped = []

    # Check and add upstream remote
    if 'upstream' not in remotes:
        print(f"[ACTION] Adding upstream remote: {upstream_clone_url}", file=sys.stderr)
        success, _, stderr = run(f"git remote add upstream {upstream_clone_url}", repo_path)
        if not success:
            return False, f"Failed to add upstream remote: {stderr}"

        # Prevent accidental pushes to upstream
        print(f"[ACTION] Configuring upstream to prevent accidental pushes", file=sys.stderr)
        success, _, stderr = run("git remote set-url --push upstream no_push", repo_path)
        if not success:
            return False, f"Failed to set upstream push URL: {stderr}"

        remotes_added.append('upstream')
    else:
        print(f"[SKIP] Upstream remote already configured", file=sys.stderr)

        # Ensure push protection is set even if remote already exists
        success, _, _ = run("git remote set-url --push upstream no_push", repo_path)
        if success:
            print(f"[ACTION] Configured upstream push protection", file=sys.stderr)

        remotes_skipped.append('upstream')

    # Check and add/update origin remote
    if 'origin' not in remotes:
        print(f"[ACTION] Adding origin remote: {fork_clone_url}", file=sys.stderr)
        success, _, stderr = run(f"git remote add origin {fork_clone_url}", repo_path)
        if not success:
            return False, f"Failed to add origin remote: {stderr}"
        remotes_added.append('origin')
    else:
        # Origin exists - verify it points to the correct fork
        success, current_origin, _ = run("git remote get-url origin", repo_path)
        if success:
            current_origin = current_origin.strip()

            # Normalize URLs for comparison (remove .git suffix, https/git@ prefix)
            def normalize_url(url):
                url = url.replace('https://', '').replace('http://', '').replace('git@', '').replace(':', '/')
                if url.endswith('.git'):
                    url = url[:-4]
                return url.lower()

            expected_normalized = normalize_url(fork_clone_url)
            current_normalized = normalize_url(current_origin)

            if current_normalized != expected_normalized:
                # Mismatch - update origin to correct fork
                print(f"[ACTION] Updating origin remote from {current_origin} to {fork_clone_url}", file=sys.stderr)
                success, _, stderr = run(f"git remote set-url origin {fork_clone_url}", repo_path)
                if not success:
                    return False, f"Failed to update origin remote: {stderr}"
                remotes_added.append('origin (updated)')
            else:
                print(f"[SKIP] Origin remote already points to correct fork", file=sys.stderr)
                remotes_skipped.append('origin')
        else:
            print(f"[SKIP] Origin remote already configured", file=sys.stderr)
            remotes_skipped.append('origin')

    # Summary
    if remotes_added:
        print(f"[SUCCESS] Added remotes: {', '.join(remotes_added)}", file=sys.stderr)
    if remotes_skipped:
        print(f"[INFO] Skipped already configured remotes: {', '.join(remotes_skipped)}", file=sys.stderr)

    print(f"[INFO] Upstream push protection enabled (prevents accidental pushes)", file=sys.stderr)

    return True, None


# ============================================================================
# GIT OPERATIONS
# ============================================================================

def validate_git_remotes(repo_path):
    """Ensure upstream and origin remotes are configured."""
    success, stdout, stderr = run("git remote -v", repo_path)
    if not success:
        return False, f"git remote failed: {stderr}"

    remotes = stdout.lower()
    if "upstream" not in remotes:
        return False, "Missing 'upstream' remote (should point to openshift repo)"
    if "origin" not in remotes:
        return False, "Missing 'origin' remote (should point to user fork)"

    return True, None


def fetch_upstream(repo_path):
    """Fetch latest changes from upstream."""
    success, _, stderr = run("git fetch upstream", repo_path)
    if not success:
        return False, f"git fetch upstream failed: {stderr}"
    return True, None


def checkout_and_pull_branch(repo_path, branch):
    """Checkout branch and pull latest from upstream."""
    # Try to checkout existing branch
    success, _, _ = run(f"git checkout {branch}", repo_path)
    if not success:
        # Create tracking branch if it doesn't exist
        success, _, stderr = run(
            f"git checkout -b {branch} --track upstream/{branch}", repo_path
        )
        if not success:
            return False, f"Failed to create tracking branch: {stderr}"

    # Pull latest from upstream
    success, _, stderr = run(f"git pull upstream {branch}", repo_path)
    if not success:
        return False, f"git pull failed: {stderr}"

    return True, None


def branch_exists(repo_path, branch_name):
    """Check if a branch exists locally."""
    success, stdout, _ = run("git branch --list", repo_path)
    if not success:
        return False

    # Parse branch list (format: "  branch-name" or "* current-branch")
    branches = [line.strip().lstrip('* ').strip() for line in stdout.split('\n')]
    return branch_name in branches


def create_working_branch(repo_path, base_working_branch):
    """
    Create a unique working branch for changes.

    If base_working_branch already exists, appends a numeric suffix
    to create a unique name (e.g., net-4.16-1, net-4.16-2, etc.)

    Returns: (success, working_branch_name, error)
    """
    working_branch = base_working_branch
    suffix = 1

    # Find a unique branch name
    while branch_exists(repo_path, working_branch):
        print(f"[debug] Branch '{working_branch}' already exists, trying with suffix", file=sys.stderr)
        working_branch = f"{base_working_branch}-{suffix}"
        suffix += 1

        # Safety limit to prevent infinite loops
        if suffix > 100:
            return False, None, f"Could not create unique branch name after 100 attempts (base: {base_working_branch})"

    # Create the branch
    success, _, stderr = run(f"git checkout -b {working_branch}", repo_path)
    if not success:
        return False, None, f"Failed to create working branch '{working_branch}': {stderr}"

    print(f"[debug] Created working branch: {working_branch}", file=sys.stderr)
    return True, working_branch, None


def commit_files(repo_path, files, commit_message):
    """
    Stage and commit specific files.

    Returns: (commit_hash, error) or (None, error_message)
    """
    # Stage the specified files
    files_str = " ".join(files)
    run(f"git add {files_str}", repo_path)

    # Check what's staged
    success, status_output, _ = run("git status --porcelain", repo_path)

    # Check if anything is staged
    if not status_output.strip():
        return None, None  # No changes to commit (not an error)

    # Commit with sign-off - use printf for proper multi-line handling
    # Escape single quotes in the message by replacing ' with '\''
    escaped_message = commit_message.replace("'", "'\\''")
    commit_cmd = f"git commit -s -m \"$(printf '%s' '{escaped_message}')\""

    success, stdout, stderr = run(commit_cmd, repo_path)
    if not success:
        # Capture more context
        _, config_name, _ = run("git config user.name", repo_path)
        _, config_email, _ = run("git config user.email", repo_path)
        return None, f"git commit failed: {stderr or stdout} (user.name={config_name}, user.email={config_email})"

    # Get commit hash
    success, stdout, _ = run("git log --oneline -1", repo_path)
    if success:
        return stdout.split()[0], None

    return None, "Failed to get commit hash"


def commit_changes(repo_path, commit_message, has_vendor, separate_vendor=False):
    """
    Stage and commit changes to go.mod, go.sum, and vendor/.

    Args:
        repo_path: Path to repository
        commit_message: Base commit message for dependency changes
        has_vendor: Whether vendor/ directory exists
        separate_vendor: If True, create separate commits for vendor/ and go.mod/go.sum

    Returns: (commit_hashes, error) where commit_hashes is a list of commit hashes
    """
    # Check what changed before staging
    success, diff_output, _ = run("git diff --name-only", repo_path)
    print(f"[debug] Files changed before staging: {diff_output}", file=sys.stderr)

    if not diff_output.strip():
        return [], "No changes to commit (files unchanged after go mod operations)"

    commits = []

    if separate_vendor and has_vendor:
        # Mode 1: Separate commits for vendor and go.mod/go.sum
        print(f"[debug] Creating separate commits for vendor and dependency files", file=sys.stderr)

        # First commit: vendor/ with "Vendor Changes" title
        vendor_msg = f"Vendor Changes\n\n{commit_message}"
        commit_hash, error = commit_files(repo_path, ["vendor/"], vendor_msg)
        if error:
            return None, error
        if commit_hash:
            commits.append(commit_hash)
            print(f"[debug] Created vendor/ commit: {commit_hash}", file=sys.stderr)

        # Second commit: go.mod and go.sum with "go.mod Changes" title
        gomod_msg = f"go.mod Changes\n\n{commit_message}"
        commit_hash, error = commit_files(repo_path, ["go.mod", "go.sum"], gomod_msg)
        if error:
            return None, error
        if commit_hash:
            commits.append(commit_hash)
            print(f"[debug] Created go.mod/go.sum commit: {commit_hash}", file=sys.stderr)
    else:
        # Mode 2: Single commit for all changes (default behavior)
        print(f"[debug] Creating single commit for all dependency changes", file=sys.stderr)

        files_to_commit = ["go.mod", "go.sum"]
        if has_vendor:
            files_to_commit.append("vendor/")

        commit_hash, error = commit_files(repo_path, files_to_commit, commit_message)
        if error:
            return None, error
        if commit_hash:
            commits.append(commit_hash)
            print(f"[debug] Created single commit: {commit_hash}", file=sys.stderr)

    if not commits:
        return [], "No changes to commit (files unchanged after go mod operations)"

    return commits, None


def commit_changes_per_module(repo_path, module_paths, module, version, cve_ids, method, fork_name=None, ocpbugs=None, extra_message=None):
    """
    Create separate commits for each module (used for staging modules).

    Args:
        repo_path: Path to repository
        module_paths: List of module paths that were modified
        module: Module name that was fixed
        version: Version applied
        cve_ids: List of CVE IDs
        method: "get" or "replace"
        fork_name: Fork name if method is "replace"
        ocpbugs: Optional JIRA bug IDs
        extra_message: Optional additional content appended to each commit message

    Returns: (commit_hashes, error) where commit_hashes is a list of commit hashes
    """
    commits = []
    cve_list = ", ".join(cve_ids)

    # Sort module paths: submodules first (alphabetically), root ('.') last
    sorted_paths = sorted(module_paths, key=lambda p: (p == '.', p))

    for module_path in sorted_paths:
        display_path = "root" if module_path == "." else module_path

        # Build commit message for this specific module
        if method == "get":
            msg = f"[{display_path}] Bump {module} to {version} to address {cve_list}"
        elif method == "replace":
            fork_path = f"github.com/openshift-sustaining/{fork_name}@{version}"
            msg = f"[{display_path}] Replace {module} with {fork_path} to address {cve_list}"
        else:
            msg = f"[{display_path}] Apply CVE fix for {cve_list}"

        # Prefix with OCPBUGS IDs if provided
        if ocpbugs:
            bug_prefix = ",".join(ocpbugs)
            msg = f"{bug_prefix}: {msg}"

        # Append any user-provided additional content
        msg = append_to_commit_message(msg, extra_message)

        # Build list of files to commit for this module
        if module_path == ".":
            files_to_commit = ["go.mod", "go.sum"]
            vendor_path = repo_path / "vendor"
        else:
            files_to_commit = [
                f"{module_path}/go.mod",
                f"{module_path}/go.sum"
            ]
            vendor_path = repo_path / module_path / "vendor"

        # Add vendor directory if it exists
        if vendor_path.exists():
            if module_path == ".":
                files_to_commit.append("vendor/")
            else:
                files_to_commit.append(f"{module_path}/vendor/")

        # Check if any of these files actually changed
        success, diff_output, _ = run("git diff --name-only", repo_path)
        if not diff_output.strip():
            print(f"[debug] Skipping {display_path}: no changes detected", file=sys.stderr)
            continue

        # Filter to only files for this module that actually changed
        changed_files = set(diff_output.strip().split('\n'))
        files_changed_for_module = []

        for file in files_to_commit:
            # Check if this file or any file under this directory changed
            if file.endswith('/'):
                # Directory - check if any file under it changed
                if any(f.startswith(file) for f in changed_files):
                    files_changed_for_module.append(file)
            else:
                # File - check exact match
                if file in changed_files:
                    files_changed_for_module.append(file)

        if not files_changed_for_module:
            print(f"[debug] Skipping {display_path}: no relevant changes", file=sys.stderr)
            continue

        # Create commit for this module
        print(f"[INFO] Creating commit for {display_path}", file=sys.stderr)
        commit_hash, error = commit_files(repo_path, files_changed_for_module, msg)
        if error:
            return None, error
        if commit_hash:
            commits.append(commit_hash)
            print(f"[SUCCESS] Created commit for {display_path}: {commit_hash}", file=sys.stderr)

    if not commits:
        return [], "No changes to commit (no files changed for any module)"

    return commits, None


# ============================================================================
# GO VERSION MANAGEMENT
# ============================================================================

def extract_go_version_from_ci_operator(repo_path):
    """
    Extract Go version from .ci-operator.yaml file.

    Parses build_root_image.tag to extract Go version.
    Example: "rhel-9-release-golang-1.24-openshift-4.21" -> "1.24"

    Returns: (go_version, None) on success or (None, error_msg) on failure
    """
    ci_operator_file = repo_path / ".ci-operator.yaml"

    if not ci_operator_file.exists():
        return None, ".ci-operator.yaml not found"

    try:
        with open(ci_operator_file) as f:
            config = yaml.safe_load(f)

        # Navigate to build_root_image.tag
        tag = config.get("build_root_image", {}).get("tag", "")

        if not tag:
            return None, "build_root_image.tag not found in .ci-operator.yaml"

        # Extract Go version from tag (e.g., "golang-1.24" -> "1.24")
        # Pattern: golang-X.Y or golang-X.Y.Z
        match = re.search(r'golang-(\d+\.\d+(?:\.\d+)?)', tag)

        if match:
            go_version = match.group(1)
            return go_version, None

        return None, f"Could not extract Go version from tag: {tag}"

    except yaml.YAMLError as e:
        return None, f"Failed to parse .ci-operator.yaml: {e}"
    except Exception as e:
        return None, f"Error reading .ci-operator.yaml: {e}"


def extract_go_version_from_go_mod(repo_path):
    """Read Go version from go.mod file (fallback method)."""
    go_mod = repo_path / "go.mod"
    if not go_mod.exists():
        return None, "go.mod not found"

    with open(go_mod) as f:
        for line in f:
            if line.startswith("go "):
                return line.split()[1].strip(), None

    return None, "go version directive not found in go.mod"


def detect_repo_go_version(repo_path):
    """
    Detect repository's Go version with fallback strategy:
    1. Try .ci-operator.yaml (CI build configuration - authoritative)
    2. Fall back to go.mod (language directive)

    Returns: (go_version, source) where source is "ci-operator" or "go.mod"
    Raises: error if neither source yields a valid version
    """
    # Try CI operator config first (preferred)
    go_version, error = extract_go_version_from_ci_operator(repo_path)
    if go_version:
        return go_version, "ci-operator"

    # Fall back to go.mod
    go_version, go_mod_error = extract_go_version_from_go_mod(repo_path)
    if go_version:
        return go_version, "go.mod"

    # Both methods failed
    return None, f"Failed to detect Go version. CI operator: {error}. go.mod: {go_mod_error}"


def fetch_go_requirement_for_module(module, version):
    """Fetch Go version required by a specific module@version."""
    url = f"https://proxy.golang.org/{module}/@v/{version}.mod"
    success, stdout, _ = run(f'curl -s "{url}"')

    if not success or not stdout:
        return None, f"Failed to fetch go.mod for {module}@{version}"

    for line in stdout.split("\n"):
        if line.startswith("go "):
            return line.split()[1].strip(), None

    return None, f"go version directive not found in {module}@{version}"


def ensure_go_version_installed(version):
    """Install Go version via goenv if not already installed."""
    # Check if already installed
    success, stdout, _ = run("goenv versions")
    if success and version in stdout:
        return True, None

    # Install
    success, _, stderr = run(f"goenv install {version}")
    if not success:
        return False, f"goenv install failed: {stderr}"

    return True, None


def set_repo_go_version(repo_path, version):
    """Set local Go version for repository."""
    success, _, stderr = run(f"goenv local {version}", repo_path)
    if not success:
        return False, f"goenv local failed: {stderr}"
    return True, None


def get_goenv_go_bin(repo_path):
    """
    Return the absolute path to the go binary for the version set by goenv in repo_path.

    Uses 'goenv which go' with cwd=repo_path so it reads the .go-version file we
    just wrote there. This bypasses PATH ordering, which matters when GVM or another
    version manager shadows goenv's shims.
    """
    success, stdout, stderr = run("goenv which go", repo_path)
    if not success or not stdout:
        return None, f"goenv which go failed: {stderr}"
    return stdout.strip(), None


# ============================================================================
# FORK OPERATIONS
# ============================================================================

def derive_fork_name(module):
    """Extract fork repository name from module path (last segment)."""
    return module.split("/")[-1]


def check_if_fork_exists(fork_name):
    """Check if openshift-sustaining fork repository exists on GitHub."""
    url = f"https://api.github.com/repos/openshift-sustaining/{fork_name}"
    success, stdout, _ = run(f'curl -s -o /dev/null -w "%{{http_code}}" "{url}"')

    if success and stdout == "200":
        return True, None
    elif success and stdout == "404":
        return False, "Fork repository does not exist"
    else:
        return False, f"Failed to check fork (HTTP {stdout})"


def extract_go_version_from_name(name):
    """
    Extract Go version from fork release name by searching for go version pattern.
    E.g., 'Security fix for CVE-2025-1234 with go1.21' -> '1.21'
         'v0.8.0 built with go1.22' -> '1.22'
         'Release go1.23.5 CVE fixes' -> '1.23.5'
         'v0.50.0-sec.2 fixes CVE-2026-25681 for Go v1.24' -> '1.24'
    Returns Go version string or None if not found.
    """
    if not name:
        return None

    # Match go1.21, go1.22.3, "Go v1.24", "Go 1.24"
    match = re.search(r'go\s*v?(\d+\.\d+(?:\.\d+)?)', name, re.IGNORECASE)
    if match:
        return match.group(1)  # Returns just the version number (e.g., "1.21")

    return None


def find_best_fork_release(fork_name, cve_ids, fix_version, repo_go_version):
    """
    Find the best fork release that:
    1. Cumulatively covers ALL CVE IDs (releases are cumulative - newer includes older fixes)
    2. Matches the repo's Go version or falls back to older Go versions
    3. Returns the earliest release that has all fixes

    Logic:
    - Each release typically fixes ONE CVE
    - If we need CVE-1 and CVE-2:
      - v0.43.0-sec1-go1.24 has CVE-1
      - v0.43.0-sec2-go1.24 has CVE-2
      - Choose v0.43.0-sec2-go1.24 (includes both cumulatively)
    - Go version fallback: 1.24 → 1.23 → 1.22 (backward, not forward)

    Returns (tag, None) on success or (None, error) on failure.
    """
    url = f"https://api.github.com/repos/openshift-sustaining/{fork_name}/releases?per_page=100"
    success, stdout, stderr = run(f'curl -s "{url}"')

    if not success:
        return None, f"Failed to fetch fork releases: {stderr}"

    try:
        releases = json.loads(stdout)
    except json.JSONDecodeError as e:
        return None, f"Failed to parse releases JSON: {e}"

    if not releases or not isinstance(releases, list):
        return None, "No releases found for fork"

    # Parse repo's Go version to major.minor (e.g., "1.21" from "1.21.5")
    repo_go_parts = repo_go_version.split(".")[:2]
    repo_go_major_minor = ".".join(repo_go_parts)

    # Build release data with CVE tracking
    # Structure: {go_version: [{"tag": "...", "name": "...", "published_at": "...", "cves_fixed": [...]}, ...]}
    releases_by_go_version = {}

    print(
        f"[debug] find_best_fork_release: fork={fork_name} "
        f"cve_ids={cve_ids} repo_go={repo_go_major_minor} "
        f"releases_fetched={len(releases)}",
        file=sys.stderr,
    )

    skipped_no_go = 0
    skipped_no_cve = 0
    matched = 0

    for release in releases:
        tag = release.get("tag_name", "")
        name = release.get("name", "")
        published_at = release.get("published_at", "")

        # Extract Go version from name
        go_version = extract_go_version_from_name(name)
        if not go_version:
            skipped_no_go += 1
            print(
                f"[debug] skip (no go version in name): tag={tag!r} name={name!r}",
                file=sys.stderr,
            )
            continue

        # Normalize to major.minor
        go_version_parts = go_version.split(".")[:2]
        go_version_normalized = ".".join(go_version_parts)

        # Find which CVEs this release fixes (only check name field)
        # Normalize both CVE ID and name to handle "CVE-2026-39829" vs "CVE 2026 39829"
        cves_in_release = []
        name_normalized = name.replace("-", " ").replace("  ", " ")
        for cve in cve_ids:
            cve_normalized = cve.replace("-", " ")
            if cve_normalized in name_normalized:
                cves_in_release.append(cve)

        # Skip if this release doesn't fix any of our target CVEs
        if not cves_in_release:
            skipped_no_cve += 1
            # Also check tag to hint if CVE is only in tag_name
            tag_normalized = tag.replace("-", " ").replace("  ", " ")
            cves_in_tag = [cve for cve in cve_ids if cve.replace("-", " ") in tag_normalized]
            print(
                f"[debug] skip (no target CVE in name): tag={tag!r} name={name!r} "
                f"go={go_version_normalized} cves_in_tag={cves_in_tag}",
                file=sys.stderr,
            )
            continue

        # Add to releases grouped by Go version
        if go_version_normalized not in releases_by_go_version:
            releases_by_go_version[go_version_normalized] = []

        releases_by_go_version[go_version_normalized].append({
            "tag": tag,
            "name": name,
            "published_at": published_at,
            "cves_fixed": cves_in_release
        })
        matched += 1
        print(
            f"[debug] match: tag={tag!r} name={name!r} "
            f"go={go_version_normalized} cves_fixed={cves_in_release}",
            file=sys.stderr,
        )

    print(
        f"[debug] summary: matched={matched} skipped_no_go={skipped_no_go} "
        f"skipped_no_cve={skipped_no_cve} "
        f"go_versions={sorted(releases_by_go_version.keys())}",
        file=sys.stderr,
    )

    if not releases_by_go_version:
        return None, f"No fork releases found fixing any of: {', '.join(cve_ids)}"

    # Sort releases within each Go version by published date (oldest first)
    # This gives us chronological order for cumulative fix tracking
    for go_ver in releases_by_go_version:
        releases_by_go_version[go_ver].sort(key=lambda x: x["published_at"])

    # Try Go versions in descending order: exact match first, then backward (1.24 → 1.23 → 1.22)
    available_versions = sorted(
        releases_by_go_version.keys(),
        key=lambda v: [int(x) for x in v.split(".")],
        reverse=True  # Descending order
    )

    repo_version_tuple = tuple(int(x) for x in repo_go_parts)

    # Build candidate list: exact match + older versions
    candidate_go_versions = []
    for go_ver in available_versions:
        ver_tuple = tuple(int(x) for x in go_ver.split("."))
        if ver_tuple <= repo_version_tuple:  # Same or older
            candidate_go_versions.append(go_ver)

    if not candidate_go_versions:
        return None, f"No fork releases found for Go {repo_go_major_minor} or older"

    # For each Go version candidate, find earliest release with all CVE fixes (cumulative)
    for go_ver in candidate_go_versions:
        releases = releases_by_go_version[go_ver]

        # Track cumulative CVE fixes
        cumulative_cves = set()

        for rel in releases:
            # Add CVEs fixed by this release
            cumulative_cves.update(rel["cves_fixed"])

            # Check if we have all required CVEs
            if all(cve in cumulative_cves for cve in cve_ids):
                # Found the earliest release with all fixes for this Go version
                return rel["tag"], None

    # No release found with all CVE fixes
    return None, f"No fork release found covering all CVE IDs: {', '.join(cve_ids)}"


def find_latest_fork_security_release(fork_name, cve_ids, fix_version, repo_go_version):
    """
    Find appropriate security patch for CVE with user selection when multiple exist.

    Algorithm:
    1. Try to find CVE fix for exact repo Go version (e.g., 1.24)
    2. If not found, fallback to next lower Go version (1.23, 1.22, ...)
    3. Extract base version from the found CVE fix
    4. Find ALL cumulative patches for that base version + Go version
    5. Identify which patch contains the CVE fix
    6. If newer patches exist, prompt user to choose
    7. Return selected version

    Example:
      Repo needs Go 1.24
      Found: v0.48.0-sec.4 fixes CVE-2026-39830 (Go 1.24)
      All patches for v0.48.0 + Go 1.24: sec.1, sec.2, sec.3, sec.4, sec.5
      → Prompt: "CVE fixed in sec.4, but sec.5 available. Choose version?"
      → Return user's choice

    Returns (tag, None) on success or (None, error) on failure.
    """
    url = f"https://api.github.com/repos/openshift-sustaining/{fork_name}/releases?per_page=100"
    success, stdout, stderr = run(f'curl -s "{url}"')

    if not success:
        return None, f"Failed to fetch fork releases: {stderr}"

    try:
        releases = json.loads(stdout)
    except json.JSONDecodeError as e:
        return None, f"Failed to parse releases JSON: {e}"

    if not releases or not isinstance(releases, list):
        return None, "No releases found for fork"

    repo_go_parts = repo_go_version.split(".")[:2]
    repo_go_major_minor = ".".join(repo_go_parts)
    repo_version_tuple = tuple(int(x) for x in repo_go_parts)

    print(
        f"[debug] find_latest_fork_security_release: fork={fork_name} "
        f"cve_ids={cve_ids} repo_go={repo_go_major_minor} "
        f"releases_fetched={len(releases)}",
        file=sys.stderr,
    )

    # Step 1: Try to find CVE for exact Go version, fallback to lower versions
    cve_found_release = None
    target_go_version = None

    # Generate fallback Go versions: 1.24 -> 1.23 -> 1.22 -> ...
    fallback_versions = []
    for minor in range(int(repo_go_parts[1]), -1, -1):
        fallback_versions.append((int(repo_go_parts[0]), minor))

    for target_go_tuple in fallback_versions:
        target_go_str = f"{target_go_tuple[0]}.{target_go_tuple[1]}"

        for release in releases:
            tag = release.get("tag_name", "")
            name = release.get("name", "")

            # Extract Go version
            go_version = extract_go_version_from_name(name)
            if not go_version:
                continue

            go_version_parts = go_version.split(".")[:2]
            go_version_normalized = ".".join(go_version_parts)
            go_ver_tuple = tuple(int(x) for x in go_version_parts)

            # Check if this matches our target Go version
            if go_ver_tuple != target_go_tuple:
                continue

            # Check if this release mentions the CVE
            name_normalized = name.replace("-", " ").replace("  ", " ")
            for cve in cve_ids:
                cve_normalized = cve.replace("-", " ")
                if cve_normalized in name_normalized:
                    cve_found_release = {
                        "tag": tag,
                        "name": name,
                        "go_version": go_version_normalized
                    }
                    target_go_version = go_version_normalized
                    print(
                        f"[debug] CVE found in release: {tag} (Go {go_version_normalized})",
                        file=sys.stderr,
                    )
                    break

            if cve_found_release:
                break

        if cve_found_release:
            if target_go_str != repo_go_major_minor:
                print(
                    f"[INFO] No fix found for Go {repo_go_major_minor}, using Go {target_go_version} instead",
                    file=sys.stderr,
                )
            break

    if not cve_found_release:
        return None, f"No fork release found for CVE(s): {', '.join(cve_ids)} (Go {repo_go_major_minor} or older)"

    # Step 2: Extract base version from the tag where CVE was found
    tag_with_fix = cve_found_release["tag"]
    base_version_match = re.match(r'^(v[\d.]+)-sec\.(\d+)', tag_with_fix)
    if not base_version_match:
        return None, f"Could not extract base version from tag: {tag_with_fix}"

    base_version = base_version_match.group(1)
    cve_fix_patch_num = int(base_version_match.group(2))

    print(
        f"[debug] CVE fixed in: base={base_version}, patch=sec.{cve_fix_patch_num}, go={target_go_version}",
        file=sys.stderr,
    )

    # Step 3: Find ALL security patches for this base version + Go version
    matching_releases = []

    for release in releases:
        tag = release.get("tag_name", "")
        name = release.get("name", "")
        published_at = release.get("published_at", "")

        # Check if tag matches base version pattern
        if not tag.startswith(base_version + "-sec"):
            continue

        # Check if Go version matches
        go_version = extract_go_version_from_name(name)
        if not go_version:
            continue

        go_version_normalized = ".".join(go_version.split(".")[:2])
        if go_version_normalized != target_go_version:
            continue

        # Extract patch number
        patch_match = re.match(r'^v[\d.]+-sec\.(\d+)', tag)
        if not patch_match:
            continue

        patch_num = int(patch_match.group(1))

        matching_releases.append({
            "tag": tag,
            "name": name,
            "published_at": published_at,
            "patch_num": patch_num
        })

    if not matching_releases:
        return None, f"No releases found for {base_version} with Go {target_go_version}"

    # Step 4: Sort by patch number
    matching_releases.sort(key=lambda x: x["patch_num"])

    # Step 5: Find the patch that contains the CVE fix
    cve_fix_release = None
    for r in matching_releases:
        if r["patch_num"] == cve_fix_patch_num:
            cve_fix_release = r
            break

    if not cve_fix_release:
        return None, f"CVE fix patch sec.{cve_fix_patch_num} not found in available releases"

    # Step 6: Check if newer patches exist beyond the CVE fix
    newer_patches = [r for r in matching_releases if r["patch_num"] > cve_fix_patch_num]

    if newer_patches:
        # Ask user to choose
        print(
            f"\n[INFO] CVE {', '.join(cve_ids)} fixed in {base_version}-sec.{cve_fix_patch_num} (Go {target_go_version})",
            file=sys.stderr,
        )
        print(
            f"[INFO] Newer cumulative patches available: sec.{matching_releases[-1]['patch_num']}",
            file=sys.stderr,
        )
        print(f"\nAvailable patch versions:", file=sys.stderr)
        for idx, r in enumerate(matching_releases, 1):
            marker = " ← CVE fixed here" if r["patch_num"] == cve_fix_patch_num else ""
            print(f"  {idx}. {r['tag']}{marker}", file=sys.stderr)

        while True:
            try:
                choice = input(f"\nSelect version (1-{len(matching_releases)}) or press Enter for latest [{matching_releases[-1]['tag']}]: ").strip()
                if not choice:
                    selected = matching_releases[-1]
                    break
                choice_idx = int(choice) - 1
                if 0 <= choice_idx < len(matching_releases):
                    selected = matching_releases[choice_idx]
                    break
                else:
                    print(f"Invalid choice. Please enter 1-{len(matching_releases)}", file=sys.stderr)
            except (ValueError, KeyboardInterrupt):
                print(f"Invalid input. Using latest: {matching_releases[-1]['tag']}", file=sys.stderr)
                selected = matching_releases[-1]
                break
    else:
        # No newer patches, use the CVE fix patch
        selected = cve_fix_release
        print(
            f"[INFO] Using {selected['tag']} (CVE fix patch, no newer versions available for Go {target_go_version})",
            file=sys.stderr,
        )

    print(
        f"[INFO] Selected: {selected['tag']} "
        f"({base_version}, Go {target_go_version}, {len(matching_releases)} total patches)",
        file=sys.stderr,
    )

    return selected["tag"], None


def fetch_fork_go_requirement(fork_name, fork_version):
    """Get Go version required by fork@version."""
    # Try module proxy first
    url = f"https://proxy.golang.org/github.com/openshift-sustaining/{fork_name}/@v/{fork_version}.mod"
    success, stdout, _ = run(f'curl -s "{url}"')

    if not success or not stdout:
        # Fallback to raw GitHub
        url = f"https://raw.githubusercontent.com/openshift-sustaining/{fork_name}/{fork_version}/go.mod"
        success, stdout, _ = run(f'curl -s "{url}"')
        if not success:
            return None, f"Failed to fetch fork go.mod"

    for line in stdout.split("\n"):
        if line.startswith("go "):
            return line.split()[1].strip(), None

    return None, f"go version not found in fork go.mod"


# ============================================================================
# COMPATIBILITY DETERMINATION
# ============================================================================

def determine_branch_compatibility(repo_go_version, fix_go_required, fork_info):
    """
    Determine if branch can use direct fix, fork, or is blocked.

    Returns: (status, details_dict)
    - status: "COMPATIBLE" | "FORK_AVAILABLE" | "BLOCKED"
    - details: method, version, reason, etc.
    """
    comparison = compare_versions(fix_go_required, repo_go_version)

    if comparison <= 0:
        # Fix is compatible with repo's Go version
        return "COMPATIBLE", {
            "method": "get",
            "reason": f"Fix requires Go {fix_go_required}, repo has {repo_go_version}"
        }

    # Fix requires newer Go version, need fork
    if not fork_info or not fork_info.get("version"):
        return "BLOCKED", {
            "method": None,
            "reason": f"Fix requires Go {fix_go_required}, repo has {repo_go_version}, no fork available"
        }

    # Fork exists, check its Go requirement
    fork_go = fork_info["go_required"]
    fork_comparison = compare_versions(fork_go, repo_go_version)

    if fork_comparison <= 0:
        return "FORK_AVAILABLE", {
            "method": "replace",
            "fork_version": fork_info["version"],
            "reason": f"Fork requires Go {fork_go}, repo has {repo_go_version}"
        }
    else:
        return "BLOCKED", {
            "method": None,
            "reason": f"Fork requires Go {fork_go}, repo has {repo_go_version}"
        }


# ============================================================================
# MODULE PATH VALIDATION AND DISCOVERY
# ============================================================================

def discover_staging_modules(repo_path):
    """
    Discover all Go modules under staging/ directory.

    Args:
        repo_path: Root repository path

    Returns: List of relative paths to staging modules (e.g., ['staging/src/k8s.io/api', ...])
    """
    staging_dir = repo_path / "staging"

    if not staging_dir.exists() or not staging_dir.is_dir():
        return []

    staging_modules = []

    # Walk through staging directory to find all go.mod files
    for root, dirs, files in os.walk(staging_dir):
        if "go.mod" in files:
            # Convert absolute path to relative path from repo root
            rel_path = Path(root).relative_to(repo_path)
            staging_modules.append(str(rel_path))

    # Sort for consistent ordering
    staging_modules.sort()

    return staging_modules


def expand_module_paths(repo_path, module_paths):
    """
    Expand module paths, discovering staging subdirectories if 'staging' is specified.

    Args:
        repo_path: Root repository path
        module_paths: List of module paths (may contain 'staging' or 'staging/subdir')

    Returns: (expanded_paths, has_staging)
        - expanded_paths: List of module paths with staging/* replaced by actual subdirs
        - has_staging: True if any staging module is present (triggers per-module commits)
    """
    expanded_paths = []
    has_staging = False

    for path in module_paths:
        if path == 'staging':
            # Magic keyword: auto-discover all staging modules
            has_staging = True
            staging_modules = discover_staging_modules(repo_path)
            if staging_modules:
                expanded_paths.extend(staging_modules)
                print(f"[INFO] Discovered {len(staging_modules)} modules in staging/", file=sys.stderr)
                for sm in staging_modules:
                    print(f"  → {sm}", file=sys.stderr)
            else:
                print(f"[WARNING] No staging modules found in staging/", file=sys.stderr)
        else:
            # Check if this is a staging path (starts with 'staging/')
            if path.startswith('staging/'):
                has_staging = True
            expanded_paths.append(path)

    return expanded_paths, has_staging


def validate_module_paths(repo_path, module_paths):
    """
    Validate that go.mod exists in all specified module paths.

    Args:
        repo_path: Root repository path
        module_paths: List of relative paths to validate (e.g., ['.', 'cmd', 'tools'])

    Returns: (success, invalid_paths)
        - success: True if all paths have go.mod, False otherwise
        - invalid_paths: List of paths that failed validation (with reason)
    """
    invalid_paths = []

    for rel_path in module_paths:
        module_full_path = repo_path / rel_path
        go_mod_file = module_full_path / "go.mod"

        # Check if directory exists
        if not module_full_path.exists():
            invalid_paths.append({
                "path": rel_path,
                "reason": f"Directory does not exist: {module_full_path}"
            })
            continue

        # Check if it's a directory
        if not module_full_path.is_dir():
            invalid_paths.append({
                "path": rel_path,
                "reason": f"Not a directory: {module_full_path}"
            })
            continue

        # Check if go.mod exists
        if not go_mod_file.exists():
            invalid_paths.append({
                "path": rel_path,
                "reason": f"go.mod not found at: {module_full_path}"
            })
            continue

    if invalid_paths:
        return False, invalid_paths

    return True, []


# ============================================================================
# FIX APPLICATION
# ============================================================================

def apply_go_get(module_path, module, version, go_bin):
    """Apply fix using go get at a specific module path."""
    success, _, stderr = run(f"{go_bin} get {module}@{version}", module_path)
    if not success:
        return False, f"go get failed: {stderr}"
    return True, None


def apply_go_replace(module_path, module, fork_name, fork_version):
    """Apply fix using go mod edit -replace at a specific module path."""
    replacement = f"github.com/openshift-sustaining/{fork_name}@{fork_version}"
    success, _, stderr = run(f"go mod edit -replace {module}={replacement}", module_path)
    if not success:
        return False, f"go mod edit failed: {stderr}"
    return True, None


def run_go_tidy_and_vendor(module_path, go_bin):
    """Run go mod tidy and go mod vendor (if vendor/ exists) at a specific module path."""
    # Tidy
    success, _, stderr = run(f"{go_bin} mod tidy", module_path)
    if not success:
        return False, False, f"go mod tidy failed: {stderr}"

    # Vendor (if directory exists)
    has_vendor = (module_path / "vendor").exists()
    if has_vendor:
        success, _, stderr = run(f"{go_bin} mod vendor", module_path)
        if not success:
            return False, has_vendor, f"go mod vendor failed: {stderr}"

    return True, has_vendor, None


def apply_fix_to_module_paths(repo_path, module_paths, module, fix_version, method, go_bin, fork_info=None):
    """
    Apply CVE fix to multiple Go modules within a repository.

    Processes modules sequentially: submodules first, then root (.) last.
    For each module, runs: go get/go mod edit → go mod tidy → go mod vendor

    Args:
        repo_path: Root path of the repository
        module_paths: List of relative paths to module directories (e.g., ['.', 'cmd', 'tools'])
                     Root ('.') is always included by default
        module: Module name to fix (e.g., golang.org/x/net)
        fix_version: Version to apply
        method: "get" or "replace"
        go_bin: Path to Go binary
        fork_info: Fork information dict (if method is "replace")

    Returns: (success, results_by_path, overall_has_vendor, error)
        - results_by_path: dict mapping module_path -> {"success": bool, "has_vendor": bool}
        - overall_has_vendor: True if any module has vendor/
    """
    results = {}
    overall_has_vendor = False

    # Sort module paths: submodules first (alphabetically), root ('.') last
    sorted_paths = sorted(module_paths, key=lambda p: (p == '.', p))

    print(f"[INFO] Applying fix to {len(sorted_paths)} module(s): {', '.join(sorted_paths)}", file=sys.stderr)

    for idx, rel_path in enumerate(sorted_paths, 1):
        module_full_path = repo_path / rel_path
        display_path = "root" if rel_path == "." else rel_path

        print(f"\n[INFO] Module {idx}/{len(sorted_paths)}: Processing '{display_path}'", file=sys.stderr)

        # Apply fix based on method
        if method == "get":
            print(f"  → Running: go get {module}@{fix_version}", file=sys.stderr)
            success, error = apply_go_get(module_full_path, module, fix_version, go_bin)
            if not success:
                print(f"[ERROR] Module {idx}/{len(sorted_paths)} ({display_path}): {error}", file=sys.stderr)
                results[rel_path] = {"success": False, "error": error}
                return False, results, overall_has_vendor, error
            print(f"  ✓ go get completed", file=sys.stderr)

        elif method == "replace":
            fork_name = fork_info["name"]
            fork_version = fork_info["version"]
            fork_path = f"github.com/openshift-sustaining/{fork_name}@{fork_version}"
            print(f"  → Running: go mod edit -replace {module}={fork_path}", file=sys.stderr)
            success, error = apply_go_replace(module_full_path, module, fork_name, fork_version)
            if not success:
                print(f"[ERROR] Module {idx}/{len(sorted_paths)} ({display_path}): {error}", file=sys.stderr)
                results[rel_path] = {"success": False, "error": error}
                return False, results, overall_has_vendor, error
            print(f"  ✓ go mod replace completed", file=sys.stderr)

        # Run go mod tidy and vendor for this module
        print(f"  → Running: go mod tidy", file=sys.stderr)
        success, has_vendor, error = run_go_tidy_and_vendor(module_full_path, go_bin)
        if not success:
            print(f"[ERROR] Module {idx}/{len(sorted_paths)} ({display_path}): {error}", file=sys.stderr)
            results[rel_path] = {"success": False, "error": error}
            return False, results, overall_has_vendor, error

        print(f"  ✓ go mod tidy completed", file=sys.stderr)
        if has_vendor:
            print(f"  ✓ go mod vendor completed", file=sys.stderr)
        else:
            print(f"  ⊘ go mod vendor skipped (no vendor/ directory)", file=sys.stderr)

        results[rel_path] = {"success": True, "has_vendor": has_vendor}
        if has_vendor:
            overall_has_vendor = True

    print(f"\n[SUCCESS] All {len(sorted_paths)} module(s) processed successfully", file=sys.stderr)
    return True, results, overall_has_vendor, None


def append_to_commit_message(commit_message, extra_message):
    """
    Append additional user-provided content to a generated commit message.

    The extra content is separated from the generated message by a blank line so
    multi-line extras render as a distinct paragraph in the final commit body.
    If extra_message is empty/None, the original message is returned unchanged.
    """
    if not extra_message:
        return commit_message
    return f"{commit_message}\n\n{extra_message}"


def build_commit_message(module, version, cve_ids, method, fork_name=None, ocpbugs=None, extra_message=None):
    """
    Build commit message based on fix method.

    If ocpbugs is provided, prefixes message with JIRA ticket IDs:
    "OCPBUGS-12345,OCPBUGS-67890: <message>"

    If extra_message is provided, it is appended to the end of the message.
    """
    cve_list = ", ".join(cve_ids)

    if method == "get":
        msg = f"Bump {module} to {version} to address {cve_list}"
    elif method == "replace":
        fork_path = f"github.com/openshift-sustaining/{fork_name}@{version}"
        msg = f"Replace {module} with {fork_path} to address {cve_list}"
    else:
        msg = f"Apply CVE fix for {cve_list}"

    # Prefix with OCPBUGS IDs if provided
    if ocpbugs:
        bug_prefix = ",".join(ocpbugs)
        msg = f"{bug_prefix}: {msg}"

    # Append any user-provided additional content
    return append_to_commit_message(msg, extra_message)


# ============================================================================
# BRANCH SETUP
# ============================================================================

def derive_working_branch_name(module, branch):
    """Generate working branch name from module and release branch."""
    vulnpkg = module.split("/")[-1]

    if branch.startswith("release-"):
        branch_version = branch.replace("release-", "")
    else:
        branch_version = branch

    return f"{vulnpkg}-{branch_version}"


def check_if_fix_already_applied(repo_path, module, expected_version, is_fork=True):
    """
    Check if the fix is already applied in go.mod.

    Args:
        repo_path: Path to repository
        module: Module name (e.g., golang.org/x/crypto)
        expected_version: Expected version/fork version
        is_fork: True if checking for fork replacement, False for direct upgrade

    Returns: (is_applied, current_version)
      - is_applied: True if fix is already applied
      - current_version: Current version/replacement if found, None otherwise
    """
    go_mod_path = Path(repo_path) / "go.mod"
    if not go_mod_path.exists():
        return False, None

    # Read go.mod
    with open(go_mod_path, 'r') as f:
        content = f.read()

    if is_fork:
        # Look for: replace golang.org/x/crypto => github.com/openshift-sustaining/crypto v0.48.0-sec.4
        fork_name = module.split('/')[-1]  # golang.org/x/crypto -> crypto
        pattern = rf'replace\s+{re.escape(module)}\s+=>\s+github\.com/openshift-sustaining/{fork_name}\s+(v[\d.]+-sec\.\d+)'

        match = re.search(pattern, content)
        if match:
            current_version = match.group(1)
            # Check if current version matches expected
            if current_version == expected_version:
                return True, current_version
    else:
        # Look for direct module version in require block
        # Pattern: golang.org/x/crypto v0.53.0
        pattern = rf'{re.escape(module)}\s+(v[\d.]+)'
        match = re.search(pattern, content)
        if match:
            current_version = match.group(1)
            # Check if current >= expected (simple string comparison works for semver)
            if current_version >= expected_version:
                return True, current_version

    return False, None


def setup_branch_and_go_environment(repo_path, branch, module):
    """
    Setup a single branch and configure Go environment:
    - Checkout and pull branch
    - Create working branch
    - Detect Go version (from .ci-operator.yaml or go.mod)
    - Install Go version via goenv
    - Set local Go version for repo

    Returns: (branch_data, error)
    """
    # Checkout and pull branch
    success, error = checkout_and_pull_branch(repo_path, branch)
    if not success:
        return None, error

    # Create working branch (with unique name if needed)
    base_working_branch = derive_working_branch_name(module, branch)
    success, working_branch, error = create_working_branch(repo_path, base_working_branch)
    if not success:
        return None, error

    # Detect repo's Go version (try .ci-operator.yaml first, then go.mod)
    result = detect_repo_go_version(repo_path)
    if isinstance(result, tuple) and len(result) == 2 and result[0]:
        go_version, source = result
        print(f"[debug] Go version detected from {source}: {go_version}", file=sys.stderr)
    else:
        # Error case
        error = result if isinstance(result, str) else "Unknown error detecting Go version"
        return None, error

    # Install and set Go version
    success, error = ensure_go_version_installed(go_version)
    if not success:
        return None, error

    success, error = set_repo_go_version(repo_path, go_version)
    if not success:
        return None, error

    # Resolve the absolute go binary path via goenv (cwd=repo_path so it reads
    # the .go-version we just wrote there). This bypasses PATH ordering issues
    # when GVM or another version manager shadows goenv's shims.
    go_bin, error = get_goenv_go_bin(repo_path)
    if not go_bin:
        return None, error
    print(f"[debug] Resolved go binary: {go_bin}", file=sys.stderr)

    return {
        "branch": branch,
        "working_branch": working_branch,
        "repo_go_version": go_version,
        "go_version_source": source,
        "go_bin": go_bin,
    }, None


# ============================================================================
# MAIN ORCHESTRATION
# ============================================================================

def parse_arguments():
    """Parse and validate command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Remediate Go CVE(s) across one or more branches with automatic fork handling",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Environment Variables:
  GITHUB_TOKEN    GitHub personal access token (required for clone mode)
  GITHUB_ORG      GitHub username/organization (defaults to 'openshift-sustaining')
                  Set to personal username for personal forks (e.g., sunku5494)

Examples:
  # Setup environment (one-time) - defaults to openshift-sustaining
  export GITHUB_TOKEN=ghp_xxxxxxxxxxxxx

  # Repository setup only (clone org fork, configure remotes)
  %(prog)s --repo github.com/openshift/hypershift

  # Local repository (existing behavior)
  %(prog)s --repo /home/user/repos/builder \\
           --vuln-pkg golang.org/x/net \\
           --fixed-version v0.38.0 \\
           --cve-ids CVE-2025-22869 \\
           --branches 4.16

  # Auto-clone with fork creation and CVE remediation
  %(prog)s --repo github.com/openshift/installer \\
           --vuln-pkg golang.org/x/net \\
           --fixed-version v0.38.0 \\
           --cve-ids CVE-2025-22869,CVE-2025-22870 \\
           --branches 4.15,4.16,4.17 \\
           --ocpbugs 12345,67890

  # Include master branch
  %(prog)s --repo /path/to/repo \\
           --vuln-pkg golang.org/x/net \\
           --fixed-version v0.38.0 \\
           --cve-ids CVE-2025-22869 \\
           --branches master,4.16,4.17

  # Separate vendor/ changes into a separate commit
  %(prog)s --repo github.com/openshift/installer \\
           --vuln-pkg golang.org/x/net \\
           --fixed-version v0.38.0 \\
           --cve-ids CVE-2025-22869 \\
           --branches 4.16 \\
           --separate-vendor-commits

  # Append extra content to the generated commit message
  %(prog)s --repo github.com/openshift/installer \\
           --vuln-pkg golang.org/x/net \\
           --fixed-version v0.38.0 \\
           --cve-ids CVE-2025-22869 \\
           --branches 4.16 \\
           --append-commit-message "Required for CVE remediation."

  # Multi-module repository (apply fix to root and submodules)
  %(prog)s --repo github.com/openshift/hypershift \\
           --vuln-pkg golang.org/x/crypto \\
           --fixed-version v0.48.0 \\
           --cve-ids CVE-2025-12345 \\
           --branches 4.16,4.17 \\
           --module-paths cmd,tools,api

  # Repository with staging directory (creates separate commit per module)
  %(prog)s --repo github.com/openshift/kubernetes \\
           --vuln-pkg golang.org/x/net \\
           --fixed-version v0.38.0 \\
           --cve-ids CVE-2025-22869 \\
           --branches 4.16 \\
           --module-paths staging
  # This discovers all modules under staging/ and creates separate commits

  # Smart fallback: same URL works even if already cloned
  %(prog)s --repo github.com/openshift/installer  # Uses ./installer if exists
        """
    )

    parser.add_argument(
        "--repo",
        required=True,
        help="Repository specification: local path OR GitHub URL. "
             "Examples: /path/to/repo OR github.com/openshift/installer. "
             "For URLs, requires GITHUB_ORG and GITHUB_TOKEN environment variables. "
             "Smart fallback: if URL given and ./repo_name exists, uses local directory."
    )

    parser.add_argument(
        "--vuln-pkg",
        required=False,
        default=None,
        help="Vulnerable Go module/package name (e.g., golang.org/x/net). "
             "Optional if only setting up repository."
    )

    parser.add_argument(
        "--fixed-version",
        required=False,
        default=None,
        help="Fixed version of the module (e.g., v0.38.0). "
             "Optional if only setting up repository."
    )

    parser.add_argument(
        "--cve-ids",
        required=False,
        default=None,
        help="Comma-separated list of CVE IDs (e.g., CVE-2025-22869,CVE-2025-22870). "
             "Optional if only setting up repository."
    )

    parser.add_argument(
        "--branches",
        required=False,
        default=None,
        help="Comma-separated list of release versions (e.g., 4.15,4.16,4.17). "
             "The 'release-' prefix will be added automatically. "
             "Special branches 'master' and 'main' are kept as-is. "
             "Optional if only setting up repository."
    )

    parser.add_argument(
        "--ocpbugs",
        required=False,
        default=None,
        help="Optional comma-separated list of JIRA OCPBUGS IDs to prefix commit messages "
             "(e.g., 12345,67890 or OCPBUGS-12345,OCPBUGS-67890). "
             "If provided, commit message will be: 'OCPBUGS-xxxxx,OCPBUGS-yyyyy: <message>'"
    )

    parser.add_argument(
        "--append-commit-message",
        "--commit-message",
        dest="append_commit_message",
        required=False,
        default=None,
        help="Additional message to append to every commit message groc creates. "
             "The content is added as a new paragraph at the end of the generated message. "
             "(e.g., --append-commit-message \"This change is required for CVE remediation.\")"
    )

    parser.add_argument(
        "--separate-vendor-commits",
        action="store_true",
        help="Create separate commits for vendor/ changes and go.mod/go.sum changes. "
             "If enabled, creates two commits: first for vendor/ (titled 'Vendor Changes'), "
             "then for go.mod/go.sum (titled 'go.mod Changes')"
    )

    parser.add_argument(
        "--min-fork-version",
        action="store_true",
        help="Select minimum (earliest) fork version with CVE fixes. "
             "Default: selects LATEST security patch for maximum cumulative fixes. "
             "With this flag: selects EARLIEST fork release (legacy behavior)."
    )

    parser.add_argument(
        "--module-paths",
        required=False,
        default=None,
        help="Comma-separated list of additional Go module paths within the repository. "
             "Root module ('.') is always included automatically. "
             "Formats: 'cmd,tools,api' (normal modules), 'staging' (auto-discover all), "
             "'staging/olm,staging/api' (specific staging modules). "
             "Any path starting with 'staging/' triggers per-module commits."
    )

    args = parser.parse_args()

    # Post-process arguments
    # Note: args.repo is NOT converted to Path here - it could be a GitHub URL

    # Process CVE IDs if provided
    if args.cve_ids:
        args.cve_ids = [cve.strip() for cve in args.cve_ids.split(",")]

    # Convert version numbers to branch names if provided
    if args.branches:
        versions = [v.strip() for v in args.branches.split(",")]
        processed_branches = []
        for version in versions:
            # Special cases: master, main - keep as-is
            if version in ("master", "main"):
                processed_branches.append(version)
            # If user passed "release-X.Y", keep it as-is
            elif version.startswith("release-"):
                processed_branches.append(version)
            # Otherwise add "release-" prefix
            else:
                processed_branches.append(f"release-{version}")
        args.branches = processed_branches

    # Process OCPBUGS IDs if provided
    if args.ocpbugs:
        bug_ids = [bug.strip() for bug in args.ocpbugs.split(",")]
        processed_bugs = []
        for bug_id in bug_ids:
            # If user passed "OCPBUGS-12345", keep it as-is
            # Otherwise add "OCPBUGS-" prefix
            if bug_id.startswith("OCPBUGS-"):
                processed_bugs.append(bug_id)
            else:
                processed_bugs.append(f"OCPBUGS-{bug_id}")
        args.ocpbugs = processed_bugs

    # Process module paths
    # Always include root ('.') by default
    module_paths = ['.']
    if args.module_paths:
        additional_paths = [p.strip() for p in args.module_paths.split(",")]
        # Add additional paths, avoiding duplicates
        for path in additional_paths:
            if path and path not in module_paths:
                module_paths.append(path)
    args.module_paths = module_paths

    return args


def main():
    args = parse_arguments()

    module = args.vuln_pkg
    fix_version = args.fixed_version
    cve_ids = args.cve_ids
    branches = args.branches
    ocpbugs = args.ocpbugs
    separate_vendor = args.separate_vendor_commits
    module_paths = args.module_paths
    extra_message = args.append_commit_message

    # ============================================================================
    # REPOSITORY SETUP PHASE
    # ============================================================================
    print(f"\n{'='*70}", file=sys.stderr)
    print(f"REPOSITORY SETUP", file=sys.stderr)
    print(f"{'='*70}", file=sys.stderr)

    # Parse repo input to determine if it's local path or URL
    repo_info = parse_repo_input(args.repo)

    # Check for parsing errors
    if repo_info.get('type') == 'error':
        print(f"[ERROR] Failed to parse repository input", file=sys.stderr)
        print(json.dumps({"error": repo_info['error']}))
        sys.exit(1)

    if repo_info['type'] == 'clone':
        # Clone mode - need to check auth, fork, clone, and setup remotes
        print(f"[INFO] Clone mode detected: {repo_info['upstream_url']}", file=sys.stderr)

        # Track what actions were taken vs skipped
        actions_taken = []
        actions_skipped = []

        # Check GitHub authentication and get GitHub org
        github_org, error = check_github_auth()
        if error:
            print(f"[ERROR] GitHub authentication/configuration failed", file=sys.stderr)
            print(json.dumps({"error": error}))
            sys.exit(1)

        # Ensure fork exists (idempotent)
        fork_url, fork_created, error = ensure_fork_exists(
            repo_info['org'],
            repo_info['repo_name'],
            github_org
        )
        if error:
            print(f"[ERROR] Fork setup failed", file=sys.stderr)
            print(json.dumps({"error": error}))
            sys.exit(1)

        if fork_created:
            actions_taken.append(f"Created fork: {fork_url}")
        else:
            actions_skipped.append(f"Fork already exists: {fork_url}")

        # Clone repository from fork (idempotent - skips if exists)
        local_path, was_cloned, error = clone_repository(
            repo_info['upstream_url'],
            repo_info['repo_name'],
            fork_url=fork_url  # Clone from fork, not upstream
        )
        if error:
            print(f"[ERROR] Clone failed", file=sys.stderr)
            print(json.dumps({"error": error}))
            sys.exit(1)

        if was_cloned:
            actions_taken.append(f"Cloned repository to: {local_path}")
        else:
            actions_skipped.append(f"Repository already cloned at: {local_path}")

        # Setup remotes (idempotent - skips if already configured)
        success, error = setup_git_remotes(
            local_path,
            repo_info['upstream_url'],
            fork_url
        )
        if error:
            print(f"[ERROR] Remote setup failed", file=sys.stderr)
            print(json.dumps({"error": error}))
            sys.exit(1)

        # Print summary
        print(f"\n{'─'*70}", file=sys.stderr)
        print(f"SETUP SUMMARY", file=sys.stderr)
        print(f"{'─'*70}", file=sys.stderr)

        if actions_taken:
            print(f"\n✅ Actions Completed:", file=sys.stderr)
            for action in actions_taken:
                print(f"   • {action}", file=sys.stderr)

        if actions_skipped:
            print(f"\n⏭️  Actions Skipped (Already Done):", file=sys.stderr)
            for action in actions_skipped:
                print(f"   • {action}", file=sys.stderr)

        print(f"\n📁 Repository Ready: {local_path}", file=sys.stderr)
    else:
        # Local path mode - use existing repo
        local_path = repo_info['path']
        print(f"[INFO] Using local repository: {local_path}", file=sys.stderr)

        if not local_path.exists():
            print(json.dumps({"error": f"Path does not exist: {local_path}"}))
            sys.exit(1)

        # For local repos, verify and update remotes if needed
        # Extract upstream URL from git remotes to determine fork URL
        success, remotes_output, _ = run("git remote -v", local_path)
        if success and 'upstream' in remotes_output.lower():
            # Parse upstream URL
            for line in remotes_output.split('\n'):
                if line.strip().lower().startswith('upstream') and 'fetch' in line.lower():
                    parts = line.split()
                    if len(parts) >= 2:
                        upstream_url = parts[1]

                        # Extract org and repo name from upstream URL
                        org, repo_name, clean_url = extract_repo_info_from_url(upstream_url)

                        if org and repo_name:
                            # Check GitHub auth to get github_org
                            github_org_temp, error = check_github_auth()
                            if not error and github_org_temp:
                                # Determine expected fork URL based on GITHUB_ORG
                                is_sustaining_org = (github_org_temp == "openshift-sustaining")
                                if is_sustaining_org:
                                    fork_repo_name = f"{org}--{repo_name}"
                                    fork_url = f"github.com/{github_org_temp}/{fork_repo_name}"
                                else:
                                    fork_url = f"github.com/{github_org_temp}/{repo_name}"

                                # Verify and update remotes
                                print(f"[INFO] Verifying git remotes configuration", file=sys.stderr)
                                success, error = setup_git_remotes(local_path, clean_url, fork_url)
                                if error:
                                    print(f"[WARNING] Failed to update remotes: {error}", file=sys.stderr)
                        break

    # ============================================================================
    # CHECK IF SETUP-ONLY MODE
    # ============================================================================
    # If CVE parameters not provided, we're in setup-only mode - exit after repo setup
    if not module or not fix_version or not cve_ids or not branches:
        print(f"\n{'='*70}", file=sys.stderr)
        print(f"REPOSITORY SETUP COMPLETE", file=sys.stderr)
        print(f"{'='*70}", file=sys.stderr)
        print(f"[SUCCESS] Repository setup completed successfully!", file=sys.stderr)
        print(f"  → Repository location: {local_path}", file=sys.stderr)

        # Verify remotes are configured
        success, stdout, _ = run("git remote -v", local_path)
        if success:
            print(f"\n[INFO] Configured remotes:", file=sys.stderr)
            for line in stdout.split('\n'):
                if line.strip():
                    print(f"  {line}", file=sys.stderr)

        print(f"\n[INFO] Repository is ready for CVE remediation.", file=sys.stderr)
        print(f"[INFO] To proceed with CVE remediation, run again with:", file=sys.stderr)
        print(f"  --vuln-pkg <module>", file=sys.stderr)
        print(f"  --fixed-version <version>", file=sys.stderr)
        print(f"  --cve-ids <cve-list>", file=sys.stderr)
        print(f"  --branches <branch-list>", file=sys.stderr)

        # Output success JSON
        output = {
            "success": True,
            "mode": "setup-only",
            "repository": str(local_path),
            "message": "Repository setup completed successfully"
        }
        print(json.dumps(output, indent=2))
        sys.exit(0)

    # ============================================================================
    # REMEDIATION MODE - CVE PARAMETERS PROVIDED
    # ============================================================================
    print(f"\n{'='*70}", file=sys.stderr)
    print(f"REMEDIATION SETUP - Pre-flight checks", file=sys.stderr)
    print(f"{'='*70}", file=sys.stderr)

    # SETUP STEP 1: Validate git remotes
    print(f"[INFO] Setup Step 1: Validating git remotes configuration", file=sys.stderr)
    success, error = validate_git_remotes(local_path)
    if not success:
        print(f"[ERROR] Setup Step 1 failed: {error}", file=sys.stderr)
        print(json.dumps({"error": error}))
        sys.exit(1)
    print(f"[SUCCESS] Setup Step 1 complete: Git remotes validated", file=sys.stderr)
    print(f"  → upstream: configured ✓", file=sys.stderr)
    print(f"  → origin: configured ✓", file=sys.stderr)

    # SETUP STEP 2: Fetch upstream
    print(f"[INFO] Setup Step 2: Fetching latest changes from upstream", file=sys.stderr)
    success, error = fetch_upstream(local_path)
    if not success:
        print(f"[ERROR] Setup Step 2 failed: {error}", file=sys.stderr)
        print(json.dumps({"error": error}))
        sys.exit(1)
    print(f"[SUCCESS] Setup Step 2 complete: Upstream fetched successfully", file=sys.stderr)

    # SETUP STEP 3: Get fix version's Go requirement (once for all branches)
    print(f"[INFO] Setup Step 3: Fetching Go requirement for {module}@{fix_version}", file=sys.stderr)
    fix_go_required, error = fetch_go_requirement_for_module(module, fix_version)
    if error:
        print(f"[ERROR] Setup Step 3 failed: {error}", file=sys.stderr)
        print(json.dumps({"error": error}))
        sys.exit(1)
    print(f"[SUCCESS] Setup Step 3 complete: Fix Go requirement determined", file=sys.stderr)
    print(f"  → Module: {module}", file=sys.stderr)
    print(f"  → Fix version: {fix_version}", file=sys.stderr)
    print(f"  → Requires Go: {fix_go_required}", file=sys.stderr)

    # Derive fork name once (used across all branches if needed)
    fork_name = derive_fork_name(module)
    print(f"  → Potential fork name: {fork_name}", file=sys.stderr)

    print(f"\n{'='*70}", file=sys.stderr)
    print(f"PROCESSING BRANCHES - CVE: {', '.join(cve_ids)}", file=sys.stderr)
    print(f"{'='*70}", file=sys.stderr)
    print(f"Branches to process: {', '.join(branches)}", file=sys.stderr)
    if ocpbugs:
        print(f"JIRA tickets: {', '.join(ocpbugs)}", file=sys.stderr)

    # GLOBAL LOOP: Process each branch completely before moving to next
    results = []
    for branch in branches:
        branch = branch.strip()
        print(f"\n{'='*70}", file=sys.stderr)
        print(f"BRANCH: {branch}", file=sys.stderr)
        print(f"{'='*70}", file=sys.stderr)

        # ==========================================
        # STEP 1: Setup branch and configure Go environment
        # ==========================================
        print(f"[INFO] Step 1: Setting up branch and configuring Go environment for {branch}", file=sys.stderr)
        branch_data, error = setup_branch_and_go_environment(local_path, branch, module)
        if error:
            print(json.dumps({"error": f"Failed to setup {branch}: {error}"}))
            sys.exit(1)

        repo_go = branch_data["repo_go_version"]
        go_source = branch_data.get("go_version_source", "unknown")
        go_bin = branch_data["go_bin"]
        working_branch = branch_data['working_branch']
        base_working_branch = derive_working_branch_name(module, branch)

        print(f"[SUCCESS] Step 1 complete: Branch and Go environment configured", file=sys.stderr)
        print(f"  → Base branch: {branch}", file=sys.stderr)

        # Show if working branch name was modified for uniqueness
        if working_branch != base_working_branch:
            print(f"  → Working branch: {working_branch} (uniquified from {base_working_branch})", file=sys.stderr)
        else:
            print(f"  → Working branch: {working_branch}", file=sys.stderr)

        print(f"  → Go version detected: {repo_go} (source: {go_source})", file=sys.stderr)
        print(f"  → Go version installed and set: {repo_go}", file=sys.stderr)

        # ==========================================
        # STEP 1b: Expand module paths (discover staging modules if needed)
        # ==========================================
        print(f"[INFO] Step 1b: Expanding module paths", file=sys.stderr)
        expanded_module_paths, has_staging = expand_module_paths(local_path, module_paths)

        if has_staging:
            print(f"[SUCCESS] Step 1b complete: Expanded module paths (staging detected)", file=sys.stderr)
            print(f"  → Total modules: {len(expanded_module_paths)}", file=sys.stderr)
        else:
            print(f"[SUCCESS] Step 1b complete: Using specified module paths", file=sys.stderr)
            print(f"  → Total modules: {len(expanded_module_paths)}", file=sys.stderr)

        # ==========================================
        # STEP 1c: Validate module paths
        # ==========================================
        print(f"[INFO] Step 1c: Validating Go module paths", file=sys.stderr)
        success, invalid_paths = validate_module_paths(local_path, expanded_module_paths)
        if not success:
            print(f"[ERROR] Step 1c failed: Invalid module paths detected", file=sys.stderr)
            for invalid in invalid_paths:
                print(f"  ✗ {invalid['path']}: {invalid['reason']}", file=sys.stderr)
            error_msg = f"Module path validation failed: {len(invalid_paths)} invalid path(s)"
            print(json.dumps({"error": error_msg}))
            sys.exit(1)

        print(f"[SUCCESS] Step 1c complete: All module paths validated", file=sys.stderr)
        for path in expanded_module_paths:
            display_path = "root" if path == "." else path
            print(f"  ✓ {display_path}: go.mod exists", file=sys.stderr)

        # ==========================================
        # STEP 2: Check compatibility and determine if fork is needed
        # ==========================================
        print(f"[INFO] Step 2: Checking Go version compatibility", file=sys.stderr)
        comparison = compare_versions(fix_go_required, repo_go)
        branch_needs_fork = comparison > 0

        print(f"[SUCCESS] Step 2 complete: Compatibility check done", file=sys.stderr)
        print(f"  → Fix requires Go: {fix_go_required}", file=sys.stderr)
        print(f"  → Repository has Go: {repo_go}", file=sys.stderr)
        print(f"  → Fork needed: {'Yes' if branch_needs_fork else 'No (direct fix possible)'}", file=sys.stderr)

        fork_info = None
        status = None
        details = {}

        if branch_needs_fork:
            # ==========================================
            # STEP 3: Fork lookup and selection
            # ==========================================
            print(f"[INFO] Step 3: Looking up openshift-sustaining fork", file=sys.stderr)
            fork_exists, fork_check_error = check_if_fork_exists(fork_name)

            if not fork_exists:
                print(f"[ERROR] Step 3 failed: Fork repository does not exist", file=sys.stderr)
                print(f"  → Fork name: {fork_name}", file=sys.stderr)
                print(f"  → Error: {fork_check_error}", file=sys.stderr)
                status = "BLOCKED"
                details = {
                    "method": None,
                    "reason": fork_check_error or "Fork repository not available"
                }
            else:
                print(f"[SUCCESS] Step 3a: Fork repository exists", file=sys.stderr)
                print(f"  → Fork: openshift-sustaining/{fork_name}", file=sys.stderr)

                # Select fork version based on algorithm choice
                if args.min_fork_version:
                    print(f"[INFO] Step 3b: Finding earliest fork release for Go {repo_go} (--min-fork-version)", file=sys.stderr)
                    fork_version, error = find_best_fork_release(
                        fork_name, cve_ids, fix_version, repo_go
                    )
                else:
                    print(f"[INFO] Step 3b: Finding latest security patch fork release for Go {repo_go}", file=sys.stderr)
                    fork_version, error = find_latest_fork_security_release(
                        fork_name, cve_ids, fix_version, repo_go
                    )
                if error:
                    print(f"[ERROR] Step 3b failed: {error}", file=sys.stderr)
                    status = "BLOCKED"
                    details = {
                        "method": None,
                        "reason": f"Fork selection failed: {error}"
                    }
                else:
                    print(f"[SUCCESS] Step 3b complete: Fork release selected", file=sys.stderr)
                    print(f"  → Selected version: {fork_version}", file=sys.stderr)

                    print(f"[INFO] Step 3c: Fetching fork Go requirement", file=sys.stderr)
                    # Get fork's Go requirement
                    fork_go_required, error = fetch_fork_go_requirement(fork_name, fork_version)
                    if error:
                        print(f"[ERROR] Step 3c failed: {error}", file=sys.stderr)
                        status = "BLOCKED"
                        details = {
                            "method": None,
                            "reason": f"Failed to determine fork Go requirement: {error}"
                        }
                    else:
                        print(f"[SUCCESS] Step 3c complete: Fork Go requirement determined", file=sys.stderr)
                        print(f"  → Fork requires Go: {fork_go_required}", file=sys.stderr)

                        fork_info = {
                            "name": fork_name,
                            "version": fork_version,
                            "go_required": fork_go_required
                        }

                        # Check if fix is already applied in base branch
                        print(f"[INFO] Step 3d: Checking if fix is already applied in base branch", file=sys.stderr)
                        is_applied, current_version = check_if_fix_already_applied(local_path, module, fork_version)
                        if is_applied:
                            print(f"[SKIP] Fix already applied in base branch {branch}", file=sys.stderr)
                            print(f"  → Current version: {current_version}", file=sys.stderr)
                            print(f"  → Expected version: {fork_version}", file=sys.stderr)
                            results.append({
                                "branch": branch,
                                "skipped": True,
                                "reason": f"Fix already applied (current: {current_version})"
                            })
                            # Clean up: delete working branch if created
                            run(f"git checkout {branch}", local_path)
                            run(f"git branch -D {working_branch}", local_path)
                            continue

                        # Determine compatibility with this fork
                        status, details = determine_branch_compatibility(repo_go, fix_go_required, fork_info)
                        print(f"[SUCCESS] Step 3 complete: Fork compatibility determined", file=sys.stderr)
                        print(f"  → Status: {status}", file=sys.stderr)
                        print(f"  → Method: {details.get('method')}", file=sys.stderr)
                        print(f"  → Reason: {details.get('reason')}", file=sys.stderr)
        else:
            # Direct fix is compatible
            print(f"[SUCCESS] Step 3 complete: Direct fix is compatible (no fork needed)", file=sys.stderr)

            # Check if fix is already applied in base branch
            print(f"[INFO] Step 3d: Checking if fix is already applied in base branch", file=sys.stderr)
            is_applied, current_version = check_if_fix_already_applied(local_path, module, fix_version, is_fork=False)
            if is_applied:
                print(f"[SKIP] Fix already applied in base branch {branch}", file=sys.stderr)
                print(f"  → Current version: {current_version}", file=sys.stderr)
                print(f"  → Expected version: {fix_version}", file=sys.stderr)
                results.append({
                    "branch": branch,
                    "skipped": True,
                    "reason": f"Fix already applied (current: {current_version})"
                })
                # Clean up: delete working branch if created
                run(f"git checkout {branch}", local_path)
                run(f"git branch -D {working_branch}", local_path)
                continue

            status = "COMPATIBLE"
            details = {
                "method": "get",
                "reason": f"Fix requires Go {fix_go_required}, repo has {repo_go}"
            }
            print(f"  → Method: go get", file=sys.stderr)

        # Update branch data with compatibility info
        branch_data.update({
            "compatibility": status,
            **details
        })

        if fork_info:
            branch_data["fork"] = fork_info

        # ==========================================
        # STEP 4: Apply fix to all module paths if not blocked
        # ==========================================
        if status != "BLOCKED":
            print(f"[INFO] Step 4: Applying fix to {len(expanded_module_paths)} module(s) using method: {details['method']}", file=sys.stderr)

            # Checkout this branch's working branch
            success, _, stderr = run(f"git checkout {branch_data['working_branch']}", local_path)
            if not success:
                branch_data["error"] = f"Failed to checkout {branch_data['working_branch']}: {stderr}"
                results.append(branch_data)
                continue

            method = details["method"]

            # Determine version and fork info based on method
            if method == "get":
                version_used = fix_version
                fork_name_used = None
                fork_info_for_apply = None
            elif method == "replace":
                version_used = details["fork_version"]
                fork_name_used = fork_info["name"]
                fork_info_for_apply = fork_info
            else:
                # Unknown method
                error = f"Unknown fix method: {method}"
                print(f"[ERROR] Step 4 failed: {error}", file=sys.stderr)
                branch_data["error"] = error
                results.append(branch_data)
                continue

            # Apply fix to all module paths (includes go get/replace, go mod tidy, go mod vendor)
            success, results_by_path, has_vendor, error = apply_fix_to_module_paths(
                local_path,
                expanded_module_paths,
                module,
                version_used,
                method,
                go_bin,
                fork_info_for_apply
            )

            if not success:
                print(f"[ERROR] Step 4 failed: {error}", file=sys.stderr)
                branch_data["error"] = error
                branch_data["module_results"] = results_by_path
                results.append(branch_data)
                continue

            # Store module-level results
            branch_data["module_results"] = results_by_path

            print(f"[SUCCESS] Step 4 complete: Fix applied to all {len(expanded_module_paths)} module(s)", file=sys.stderr)

            # ==========================================
            # STEP 6: Create commit(s)
            # ==========================================
            print(f"[INFO] Step 6: Creating Git commit(s)", file=sys.stderr)

            # Choose commit strategy based on whether staging modules are present
            if has_staging:
                # Staging detected: create separate commit for each module
                print(f"[INFO] Staging modules detected: creating separate commit for each module", file=sys.stderr)
                commit_hashes, error = commit_changes_per_module(
                    local_path,
                    expanded_module_paths,
                    module,
                    version_used,
                    cve_ids,
                    method,
                    fork_name_used,
                    ocpbugs,
                    extra_message
                )
            else:
                # No staging: use standard commit strategy (single or vendor-separate)
                commit_msg = build_commit_message(module, version_used, cve_ids, method, fork_name_used, ocpbugs, extra_message)
                commit_hashes, error = commit_changes(local_path, commit_msg, has_vendor, separate_vendor)

            if error:
                print(f"[ERROR] Step 6 failed: {error}", file=sys.stderr)
                branch_data["error"] = error
                results.append(branch_data)
                continue

            # Store commits (as list for consistency, single or multiple)
            branch_data["commits"] = commit_hashes
            if has_staging:
                branch_data["commit_message"] = "Per-module commits (staging detected)"
            else:
                commit_msg = build_commit_message(module, version_used, cve_ids, method, fork_name_used, ocpbugs, extra_message)
                branch_data["commit_message"] = commit_msg

            print(f"[SUCCESS] Step 6 complete: {len(commit_hashes)} commit(s) created", file=sys.stderr)
            for i, commit_hash in enumerate(commit_hashes, 1):
                print(f"  → Commit {i}: {commit_hash}", file=sys.stderr)
        else:
            print(f"[BLOCKED] Cannot proceed: {details.get('reason')}", file=sys.stderr)

        results.append(branch_data)
        print(f"\n{'='*70}", file=sys.stderr)
        print(f"BRANCH {branch} COMPLETE", file=sys.stderr)
        print(f"{'='*70}\n", file=sys.stderr)

    # Output final results
    output = {
        "success": True,
        "module": module,
        "fix_version": fix_version,
        "fix_go_required": fix_go_required,
        "cve_ids": cve_ids,
        "branches": results
    }

    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
