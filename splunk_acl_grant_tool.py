#!/usr/bin/env python3
# =============================================================================
#  Splunk ACL Grant Tool
#  ---------------------------------------------------------------------------
#  Owner  : Shahpasandi
#  Website: https://shahpasandi.github.io/
#  ---------------------------------------------------------------------------
#  Interactive tool to grant Read permission on Splunk saved searches to
#  either a USER or a ROLE via the Splunk REST API (ACL endpoint).
#
#  Features:
#    - Collects connection details interactively (host, port, username, SSL).
#    - Auto-discovers users and roles from the Splunk instance.
#    - Lets you choose the target type: USER or ROLE.
#    - Preserves the original owner so the search runs with owner's perms.
#    - Sets sharing='app' so the search is visible at app level.
#    - Uses the dedicated ACL endpoint (acl_update / POST acl) with the
#      correct parameter name "perms.read" (dot notation).
#    - Continues on per-search failures and prints a final summary.
#
#  Requirements:
#    pip install splunk-sdk
#
#  Usage:
#    python splunk_acl_grant_tool.py
#    python splunk_acl_grant_tool.py --host splunkweb.khpc.local --port 8089
#    python splunk_acl_grant_tool.py --host splunkweb.khpc.local --no-verify
# =============================================================================

import argparse
import getpass
import socket
import sys

try:
    from splunklib import client
    from splunklib.binding import AuthenticationError
except ImportError:
    print("ERROR: splunk-sdk is not installed. Run: pip install splunk-sdk")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Defaults (used when the user just presses Enter)
# ---------------------------------------------------------------------------
DEFAULT_HOST = "localhost"
DEFAULT_PORT = 8089
DEFAULT_USERNAME = "admin"
DEFAULT_VERIFY_SSL = False  # Splunk commonly uses a self-signed cert


# ---------------------------------------------------------------------------
# CLI arguments
# ---------------------------------------------------------------------------
def parse_args():
    parser = argparse.ArgumentParser(
        description="Grant Read permission on Splunk saved searches "
                    "to a user or a role."
    )
    parser.add_argument("--host", help="Splunk host or FQDN")
    parser.add_argument("--port", type=int, help="Management port (default 8089)")
    parser.add_argument("--username", help="Login username")
    parser.add_argument(
        "--verify",
        dest="verify",
        action="store_true",
        help="Verify SSL certificate (default: off)",
    )
    parser.add_argument(
        "--no-verify",
        dest="verify",
        action="store_false",
        help="Do not verify SSL certificate (default)",
    )
    parser.set_defaults(verify=None)
    return parser.parse_args()


# ---------------------------------------------------------------------------
# Connection helpers
# ---------------------------------------------------------------------------
def prompt_value(label, default):
    """Prompt for a value, returning the default if the user presses Enter."""
    value = input(f"{label} [{default}]: ").strip()
    return value if value else default


def check_port(host, port, timeout=5):
    """Return True if a TCP connection to host:port succeeds."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError as exc:
        print(f"WARNING: Could not reach {host}:{port} -> {exc}")
        return False


def collect_connection_settings(args):
    """Collect connection settings from CLI args or interactive prompts."""
    print("=" * 60)
    print("  Splunk Connection Settings")
    print("=" * 60)

    host = args.host or prompt_value("Splunk host / FQDN", DEFAULT_HOST)
    port = args.port or int(prompt_value("Management port", DEFAULT_PORT))
    username = args.username or prompt_value("Username", DEFAULT_USERNAME)

    if args.verify is not None:
        verify = args.verify
    else:
        answer = prompt_value(
            "Verify SSL certificate? (y/n)",
            "n" if not DEFAULT_VERIFY_SSL else "y",
        )
        verify = answer.lower().startswith("y")

    print(f"\nTarget : https://{host}:{port}")
    print(f"User   : {username}")
    print(f"Verify : {verify}")

    if not check_port(host, port):
        if not input("Continue anyway? (y/n): ").strip().lower().startswith("y"):
            print("Aborted.")
            sys.exit(0)

    return host, port, username, verify


def connect_to_splunk(host, port, username, verify):
    """Prompt for password and return a connected Splunk service object."""
    password = getpass.getpass(f"Password for '{username}': ")

    try:
        service = client.connect(
            host=host,
            port=port,
            username=username,
            password=password,
            verify=verify,
        )
    except AuthenticationError:
        print("ERROR: Authentication failed (wrong username or password).")
        sys.exit(1)
    except Exception as exc:
        print(f"ERROR: Could not connect: {exc}")
        sys.exit(1)

    print("Connected successfully.\n")
    return service


# ---------------------------------------------------------------------------
# Discovery helpers
# ---------------------------------------------------------------------------
def get_all_users(service):
    """Return a sorted list of non-system usernames."""
    try:
        users = service.users.list()
        names = [
            u.name
            for u in users
            if u.name not in ("admin", "splunk-system-user")
        ]
        return sorted(names)
    except Exception as exc:
        print(f"ERROR: Could not list users: {exc}")
        return []


def get_all_roles(service):
    """Return a sorted list of role names."""
    try:
        roles = service.roles.list()
        return sorted(r.name for r in roles)
    except Exception as exc:
        print(f"ERROR: Could not list roles: {exc}")
        return []


def get_saved_searches_by_owner(service, owner, app="search"):
    """Return saved searches owned by 'owner' in the given app (user sharing)."""
    try:
        searches = service.saved_searches.list(
            owner=owner, app=app, sharing="user"
        )
        return sorted(searches, key=lambda s: s.name)
    except Exception as exc:
        print(f"ERROR: Could not list searches for '{owner}': {exc}")
        return []


# ---------------------------------------------------------------------------
# Interactive selection helpers
# ---------------------------------------------------------------------------
def display_searches(searches):
    """Print numbered list of searches."""
    if not searches:
        print("No searches found.")
        return

    print("\nSaved searches found:")
    print("-" * 60)
    for idx, search in enumerate(searches, 1):
        print(f"{idx:3d}. {search.name}")
    print("-" * 60)


def get_user_selection(searches):
    """Ask the user which searches to include. Returns list of search objects."""
    if not searches:
        return []

    while True:
        choice = input(
            "\nEnter search numbers (e.g. '1,3,5') or 'all' for every search: "
        ).strip().lower()

        if choice == "all":
            return searches

        try:
            indices = [int(x.strip()) - 1 for x in choice.split(",")]
            if all(0 <= i < len(searches) for i in indices):
                return [searches[i] for i in indices]
            print("ERROR: One or more numbers are out of range.")
        except ValueError:
            print("ERROR: Use comma-separated numbers or 'all'.")


def choose_target_type():
    """
    Ask whether the permission target is a USER or a ROLE.

    Returns one of: "user", "role".
    """
    print("\nGrant permission to:")
    print("  1. A user   (Splunk maps the user to its roles internally)")
    print("  2. A role   (recommended: standard Splunk access model)")
    while True:
        choice = input("Choose target type [1/2] (default: 2): ").strip() or "2"
        if choice == "1":
            return "user"
        if choice == "2":
            return "role"
        print("ERROR: Enter 1 or 2.")


def choose_target_name(service, target_type):
    """
    Discover available users or roles and let the user pick one by name.

    Returns the chosen name (str).
    """
    if target_type == "user":
        items = get_all_users(service)
        label = "users"
    else:
        items = get_all_roles(service)
        label = "roles"

    if not items:
        print(f"ERROR: Could not fetch {label}.")
        sys.exit(1)

    print(f"\nAvailable {label}:")
    for i, name in enumerate(items, 1):
        print(f"{i:3d}. {name}")

    while True:
        target = input(
            f"\nTarget {target_type} name (e.g. "
            f"{'khpsec' if target_type == 'user' else 'user'}): "
        ).strip()
        if target in items:
            return target
        print(f"{target_type.capitalize()} '{target}' not in list. Try again.")


# ---------------------------------------------------------------------------
# Core operation
# ---------------------------------------------------------------------------
def grant_read_permission(search, target_type, target_name):
    """
    Grant Read permission on 'search' to a user or role via the ACL endpoint.

    - target_type: "user" or "role"
    - target_name: the username or role name

    Splunk's ACL endpoint accepts either a username or a role name in
    perms.read. When a username is supplied, Splunk maps it to the user's
    roles internally; supplying a role directly is the standard model.

    Tries acl_update() first; falls back to POST on the 'acl' sub-resource.

    Returns (success: bool, error_message or None).
    """
    acl = search.content.get("eai:acl", {})
    original_owner = acl.get("owner", "spladmin")

    # Parameter name MUST be "perms.read" (dot notation).
    acl_params = {
        "sharing": "app",
        "owner": original_owner,
        "perms.read": target_name,
    }

    acl_update = getattr(search, "acl_update", None)
    if callable(acl_update):
        try:
            acl_update(**acl_params)
            try:
                search.refresh()
            except Exception:
                pass
            return True, None
        except Exception as exc:
            return False, f"acl_update failed: {exc}"

    try:
        search.post("acl", **acl_params)
        try:
            search.refresh()
        except Exception:
            pass
        return True, None
    except Exception as exc:
        return False, f"POST acl failed: {exc}"


# ---------------------------------------------------------------------------
# Misc
# ---------------------------------------------------------------------------
def confirm(prompt):
    """Return True if the user answers y/yes."""
    return input(prompt).strip().lower() in ("y", "yes")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    args = parse_args()

    print("=" * 60)
    print("  Splunk ACL Grant Tool")
    print("  Owner: Shahpasandi  |  https://shahpasandi.github.io/")
    print("=" * 60)

    host, port, username, verify = collect_connection_settings(args)
    service = connect_to_splunk(host, port, username, verify)

    owner = input(
        "Owner of the searches (default: spladmin): "
    ).strip() or "spladmin"

    app = input(
        "App context to search in (default: search): "
    ).strip() or "search"

    print(f"\nLooking for searches owned by '{owner}' in app '{app}' ...")
    searches = get_saved_searches_by_owner(service, owner, app)
    if not searches:
        print("No searches found. Exiting.")
        sys.exit(0)

    display_searches(searches)
    selected = get_user_selection(searches)
    if not selected:
        print("Nothing selected. Exiting.")
        sys.exit(0)

    # Choose target type (user or role) and target name.
    target_type = choose_target_type()
    target_name = choose_target_name(service, target_type)

    print("\n" + "=" * 60)
    print("Summary:")
    print(f"  Server            : https://{host}:{port}")
    print(f"  Searches selected : {len(selected)}")
    print(f"  Target            : {target_type} '{target_name}'")
    print(f"  Permission        : Read (sharing=app, owner preserved)")
    print("=" * 60)

    if not confirm("Proceed? (y/n): "):
        print("Cancelled.")
        sys.exit(0)

    print("\nApplying changes ...")
    ok = fail = 0
    for search in selected:
        success, error = grant_read_permission(search, target_type, target_name)
        if success:
            print(f"  [OK]   {search.name}")
            ok += 1
        else:
            print(f"  [FAIL] {search.name} -> {error}")
            fail += 1

    print("\n" + "=" * 60)
    print("Done.")
    print(f"  Succeeded: {ok}")
    print(f"  Failed   : {fail}")
    print("=" * 60)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        sys.exit(130)