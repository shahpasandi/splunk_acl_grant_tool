# Splunk ACL Grant Tool

An interactive command-line tool to grant **Read** permission on Splunk saved searches to either a **user** or a **role**, using the Splunk REST API (ACL endpoint).

**Owner:** Shahpasandi — [https://shahpasandi.github.io/](https://shahpasandi.github.io/)

---

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
  - [Interactive Mode](#interactive-mode-recommended)
  - [Command-Line Arguments](#command-line-arguments)
- [How It Works](#how-it-works)
- [Users vs. Roles](#users-vs-roles)
- [Project Structure](#project-structure)
- [License](#license)
- [Author](#author)

---

## Features

- Interactive connection setup: host, port, username, and SSL verification.
- Auto-discovers users, roles, and saved searches from the Splunk instance.
- Grants Read permission to a **user** or a **role** (role is recommended).
- Preserves the original owner of each search so it runs with the owner's permissions. The target user or role does not need direct index access.
- Sets `sharing='app'` so the search is visible at the app level.
- Uses the dedicated ACL endpoint (`acl_update` / `POST acl`) with the correct `perms.read` parameter.
- Continues on per-search failures and prints a final summary.
- Optional command-line arguments for non-interactive connection setup.

---

## Requirements

- Python 3.8 or newer
- Splunk Enterprise (any recent version)
- `splunk-sdk` (see `requirements.txt`)

---

## Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/YOUR_USERNAME/Splunk_ACL_Grant_Tool.git
   cd Splunk_ACL_Grant_Tool
   ```

2. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

> Replace `YOUR_USERNAME` with your actual GitHub username.

---

## Usage

### Interactive Mode (recommended)

Run the script:

```bash
python splunk_acl_grant_tool.py
```

You will be prompted for:

1. Splunk host / FQDN, management port (default `8089`), username, and SSL verification.
2. Password (hidden input).
3. Owner of the searches (default `spladmin`).
4. App context (default `search`).
5. Which saved searches to update (numbers or `all`).
6. Target type: `1` for a user, `2` for a role (default).
7. Target name (chosen from the discovered list).
8. Final confirmation.

### Command-Line Arguments

For non-interactive connection setup, pass arguments directly:

```bash
python splunk_acl_grant_tool.py --host splunkweb.example.local --port 8089 --username spladmin --no-verify
```

| Argument | Description |
|---|---|
| `--host` | Splunk host or FQDN |
| `--port` | Management port (default `8089`) |
| `--username` | Login username |
| `--verify` | Verify SSL certificate |
| `--no-verify` | Do not verify SSL certificate (default) |

---

## How It Works

For each selected saved search, the tool sends an ACL update request to:

```
POST /servicesNS/<owner>/<app>/saved/searches/<name>/acl
```

with the following parameters:

- `sharing=app`
- `owner=<original owner>` (preserved)
- `perms.read=<target user or role>`

This grants Read permission to the target while keeping the search running under the original owner's permissions.

---

## Users vs. Roles

Splunk's access model is **role-based**. Granting permission to a role is the standard approach: every user who holds that role inherits the access.

Granting permission to a username also works (Splunk maps the user to its roles internally), but the role-based approach is recommended for maintainability.

---

## Project Structure

```
Splunk_ACL_Grant_Tool/
├── .gitignore
├── CHANGELOG.md
├── LICENSE
├── README.md
├── requirements.txt
└── splunk_acl_grant_tool.py
```

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

```

