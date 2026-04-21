# -*- coding: utf-8 -*-
"""
HTTP connection plugin for Ansible.

Enables Ansible to connect to remote hosts via HTTP/HTTPS protocol
instead of SSH. Requires the 'ansibled' agent running on target hosts.

Inventory configuration:
    ansible_connection: http
    ansible_http_url: http://target-host:8443
    ansible_http_token: my-secret-token
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import json
import os
import shutil
import tempfile
import traceback

from ansible.module_utils.basic import missing_required_lib
from ansible.plugins.connection import ConnectionBase, ensure_connect

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry

    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


DOCUMENTATION = """
---
author: Ansible HTTP Team
name: http
short_description: Connect via HTTP/HTTPS to ansibled agent
description:
    - This connection plugin allows Ansible to execute commands and transfer files
      over HTTP/HTTPS protocol instead of SSH.
    - Requires the 'ansibled' agent to be running on the target host.
    - Supports both HTTP (plain, for internal networks) and HTTPS (with optional
      self-signed certificates or CA-verified certificates).
    - Supports mTLS (mutual TLS) for bidirectional certificate authentication.
options:
    url:
        description:
            - The full URL of the ansibled agent on the target host.
            - Must include the scheme (http:// or https://).
        vars:
            - name: ansible_http_url
        required: true
    token:
        description:
            - Authentication token for the ansibled agent.
        vars:
            - name: ansible_http_token
    token_file:
        description:
            - Path to a file containing the authentication token.
            - Takes precedence over the token option if both are set.
        vars:
            - name: ansible_http_token_file
    validate_certs:
        description:
            - Whether to validate TLS certificates.
            - Set to false for self-signed certificates without a custom CA.
        vars:
            - name: ansible_http_validate_certs
        default: true
        type: bool
    ca_path:
        description:
            - Path to a CA certificate file or directory for verifying
              self-signed certificates.
        vars:
            - name: ansible_http_ca_path
    client_cert:
        description:
            - Path to the client certificate file for mTLS authentication.
        vars:
            - name: ansible_http_client_cert
    client_key:
        description:
            - Path to the client private key file for mTLS authentication.
        vars:
            - name: ansible_http_client_key
    timeout:
        description:
            - HTTP request timeout in seconds.
        vars:
            - name: ansible_http_timeout
        default: 30
        type: int
    proxy:
        description:
            - HTTP/HTTPS proxy URL.
        vars:
            - name: ansible_http_proxy
    retry_count:
        description:
            - Number of retry attempts for failed requests.
        vars:
            - name: ansible_http_retry_count
        default: 3
        type: int
    retry_interval:
        description:
            - Interval in seconds between retry attempts.
        vars:
            - name: ansible_http_retry_interval
        default: 2
        type: int
    pipeline:
        description:
            - Enable pipelining to reduce RTT per module execution.
        vars:
            - name: ansible_http_pipeline
        default: true
        type: bool
    socket_timeout:
        description:
            - Socket connection timeout in seconds.
        vars:
            - name: ansible_http_socket_timeout
        default: 10
        type: int
"""


class Connection(ConnectionBase):
    """HTTP-based connection plugin for Ansible."""

    transport = "http"
    has_pipelining = True
    has_native_async = False
    always_pipeline_modules = True

    def __init__(self, play_context, new_stdin, *args, **kwargs):
        super(Connection, self).__init__(play_context, new_stdin, *args, **kwargs)
        self._session_id = None
        self._http_session = None
        self._connected = False

    def _log(self, level, msg):
        """Log a message with the connection plugin prefix."""
        getattr(self._display, level)("[http] %s" % msg)

    def _build_session(self):
        """Build and configure a requests.Session."""
        if not HAS_REQUESTS:
            self._log(
                "error",
                "The 'requests' Python library is required for the http connection plugin. "
                "Install it with: pip install requests",
            )
            raise ImportError(missing_required_lib("requests"))

        session = requests.Session()

        # --- Certificate verification ---
        validate_certs = self.get_option("validate_certs")
        if not validate_certs:
            # Self-signed cert, skip verification
            session.verify = False
            # Suppress InsecureRequestWarning
            import urllib3

            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        else:
            ca_path = self.get_option("ca_path")
            if ca_path:
                # Self-signed cert with custom CA
                session.verify = ca_path
            else:
                # CA-signed cert, use system CA pool
                session.verify = True

        # --- mTLS client certificate ---
        client_cert = self.get_option("client_cert")
        client_key = self.get_option("client_key")
        if client_cert and client_key:
            session.cert = (client_cert, client_key)
        elif client_cert:
            session.cert = client_cert

        # --- Proxy ---
        proxy = self.get_option("proxy")
        if proxy:
            session.proxies = {"http": proxy, "https": proxy}

        # --- Timeout ---
        session.timeout = self.get_option("timeout")

        # --- Retry ---
        retry_count = self.get_option("retry_count")
        retry_interval = self.get_option("retry_interval")
        retry = Retry(
            total=retry_count,
            backoff_factor=retry_interval,
            status_forcelist=[502, 503, 504],
            allowed_methods=["GET", "POST", "PUT"],
        )
        adapter = HTTPAdapter(max_retries=retry)
        session.mount("http://", adapter)
        session.mount("https://", adapter)

        return session

    def _get_token(self):
        """Resolve the authentication token from config or file."""
        token_file = self.get_option("token_file")
        if token_file:
            try:
                with open(token_file, "r") as f:
                    token = f.read().strip()
                    if token:
                        return token
            except (IOError, OSError) as e:
                self._log("warning", "Failed to read token file %s: %s" % (token_file, e))

        token = self.get_option("token")
        if token:
            return token

        raise AnsibleHttpError("No authentication token configured. Set ansible_http_token or ansible_http_token_file")

    def _url(self, path):
        """Build the full URL for an API endpoint."""
        base = self.get_option("url")
        if not base:
            raise AnsibleHttpError("ansible_http_url is not configured")
        base = base.rstrip("/")
        return "%s%s" % (base, path)

    def _request(self, method, path, **kwargs):
        """Make an HTTP request and return the response."""
        url = self._url(path)

        # Add session header if we have one
        headers = kwargs.pop("headers", {})
        if self._session_id:
            headers["X-Session-Id"] = self._session_id

        kwargs["headers"] = headers

        # Set timeout if not explicitly provided
        if "timeout" not in kwargs:
            kwargs["timeout"] = self.get_option("timeout")

        self._log("vvvv", "%s %s" % (method.upper(), url))

        try:
            resp = self._http_session.request(method, url, **kwargs)
        except requests.exceptions.ConnectionError as e:
            raise AnsibleHttpError("Connection failed to %s: %s" % (url, str(e)))
        except requests.exceptions.Timeout as e:
            raise AnsibleHttpError("Request timed out to %s: %s" % (url, str(e)))
        except requests.exceptions.RequestException as e:
            raise AnsibleHttpError("Request failed to %s: %s" % (url, str(e)))

        # Handle error responses
        if resp.status_code >= 400:
            try:
                error_data = resp.json()
                error_code = error_data.get("error", "unknown")
                error_msg = error_data.get("message", resp.text)
            except (ValueError, json.JSONDecodeError):
                error_code = "http_%d" % resp.status_code
                error_msg = resp.text

            if resp.status_code == 401:
                raise AnsibleHttpError("Authentication failed: %s" % error_msg)
            elif resp.status_code == 404:
                raise AnsibleHttpError("Endpoint not found: %s" % url)
            else:
                raise AnsibleHttpError("HTTP %d [%s]: %s" % (resp.status_code, error_code, error_msg))

        return resp

    def _connect(self):
        """Connect to the ansibled agent. No persistent connection is needed for HTTP."""
        if self._connected:
            return

        # Build the HTTP session
        self._http_session = self._build_session()

        # Health check
        try:
            resp = self._request("GET", "/healthz")
            if resp.json().get("status") != "ok":
                raise AnsibleHttpError("Agent health check failed: %s" % resp.text)
        except AnsibleHttpError:
            raise
        except Exception as e:
            raise AnsibleHttpError("Failed to connect to agent: %s" % str(e))

        # Authenticate and create session
        token = self._get_token()
        resp = self._request("POST", "/api/v1/session/connect", json={"token": token})
        data = resp.json()
        self._session_id = data.get("session_id")

        if not self._session_id:
            raise AnsibleHttpError("Agent did not return a session_id")

        self._log("vv", "Session established: %s" % self._session_id)
        self._connected = True

    @ensure_connect
    def exec_command(self, cmd, in_data=None, sudoable=True):
        """Execute a command on the remote host via HTTP."""
        self._log("vv", "Executing command: %s (in_data=%s, sudoable=%s)" % (cmd, "present" if in_data else "none", sudoable))

        if not cmd:
            # Ansible sometimes calls exec_command with an empty cmd
            # when using pipelining - the actual command is in in_data
            if in_data:
                # For pipelining: interpret in_data as a script to run
                cmd = "sh -s"
            else:
                return 0, b"", b""

        payload = {
            "command": cmd,
            "sudo": sudoable,
        }

        if in_data is not None:
            payload["stdin"] = base64.b64encode(in_data.encode() if isinstance(in_data, str) else in_data).decode()

        resp = self._request("POST", "/api/v1/command/exec", json=payload)
        data = resp.json()

        rc = data.get("rc", 1)
        stdout_b64 = data.get("stdout", "")
        stderr_b64 = data.get("stderr", "")

        try:
            stdout = base64.b64decode(stdout_b64) if stdout_b64 else b""
        except Exception:
            stdout = stdout_b64.encode() if isinstance(stdout_b64, str) else b""

        try:
            stderr = base64.b64decode(stderr_b64) if stderr_b64 else b""
        except Exception:
            stderr = stderr_b64.encode() if isinstance(stderr_b64, str) else b""

        self._log("vvvv", "Command result: rc=%d, stdout=%d bytes, stderr=%d bytes" % (rc, len(stdout), len(stderr)))

        return rc, stdout, stderr

    @ensure_connect
    def put_file(self, in_path, out_path):
        """Upload a file to the remote host."""
        self._log("vv", "Uploading %s -> %s" % (in_path, out_path))

        if not os.path.exists(in_path):
            raise AnsibleHttpError("File not found: %s" % in_path)

        file_size = os.path.getsize(in_path)

        with open(in_path, "rb") as f:
            files = {"file": (os.path.basename(in_path), f)}
            data = {"path": out_path}

            # Set a longer timeout for large files
            timeout = max(self.get_option("timeout"), int(file_size / 1024 / 1024) + 30)

            resp = self._request(
                "POST",
                "/api/v1/file/upload",
                files=files,
                data=data,
                timeout=timeout,
            )

        result = resp.json()
        self._log(
            "vvvv",
            "Upload complete: %s (size=%s, checksum=%s)"
            % (result.get("path", out_path), result.get("size", "?"), result.get("checksum", "?")),
        )

    @ensure_connect
    def fetch_file(self, in_path, out_path):
        """Download a file from the remote host."""
        self._log("vv", "Downloading %s -> %s" % (in_path, out_path))

        resp = self._request(
            "GET",
            "/api/v1/file/download",
            params={"path": in_path},
        )

        # Write the response body to the output file
        out_dir = os.path.dirname(out_path)
        if out_dir and not os.path.exists(out_dir):
            os.makedirs(out_dir)

        with open(out_path, "wb") as f:
            f.write(resp.content)

        self._log("vvvv", "Download complete: %s (%d bytes)" % (out_path, len(resp.content)))

    def close(self):
        """Disconnect from the ansibled agent."""
        if not self._connected:
            return

        if self._session_id:
            try:
                self._request("POST", "/api/v1/session/disconnect", json={"session_id": self._session_id})
            except Exception:
                pass  # Best effort

        self._session_id = None
        self._connected = False
        self._log("vv", "Disconnected")

    def reset(self):
        """Reset the connection state."""
        self.close()
        self._http_session = None


class AnsibleHttpError(Exception):
    """Custom exception for HTTP connection plugin errors."""

    pass
