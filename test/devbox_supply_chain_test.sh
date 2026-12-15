#!/usr/bin/env bash
# Security property: a party who can replace the Devbox (or nsc) release asset,
# including every checksum served from that same release, must not get a program
# installed onto PATH or executed by the image build.
#
# The install text is taken from the Dockerfile and run with the real curl and
# tar. Only the bytes returned for that download are attacker-controlled.
# This test fails while those bytes are installed or executed. It passes when
# the build rejects them without leaving the program on PATH or running it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKERFILE="${ROOT}/Dockerfile"

if [[ ! -f "${DOCKERFILE}" ]]; then
  echo "missing Dockerfile at ${DOCKERFILE}" >&2
  exit 2
fi

if ! command -v python3 >/dev/null || ! command -v openssl >/dev/null || ! command -v curl >/dev/null || ! command -v tar >/dev/null; then
  echo "python3, openssl, curl, and tar are required" >&2
  exit 2
fi

if ! sudo -n true >/dev/null 2>&1; then
  echo "passwordless sudo is required to replay the root image install" >&2
  exit 2
fi

WORKDIR="$(mktemp -d)"
cleanup() {
  if [[ -n "${SERVER_PID:-}" ]]; then
    kill "${SERVER_PID}" >/dev/null 2>&1 || true
    wait "${SERVER_PID}" >/dev/null 2>&1 || true
  fi
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

python3 - "${DOCKERFILE}" "${WORKDIR}/install.sh" <<'PY'
import sys

dockerfile, out_path = sys.argv[1:]
args = {}
selected = []
pending = None


def expand(text: str) -> str:
    # Dockerfile expands ARG values in the RUN shell before it starts.
    # Leave command substitutions for the shell that actually runs the install.
    for key, value in args.items():
        text = text.replace("${" + key + "}", value)
        text = text.replace("$" + key, value)
    return text


def finish(parts):
    raw = []
    for index, part in enumerate(parts):
        if index == 0:
            part = part.strip()
            if part.startswith("RUN "):
                part = part[4:]
        stripped = part.rstrip()
        # A trailing backslash joins the next Dockerfile line the way the
        # shell does: the backslash and the line break both disappear.
        if stripped.endswith("\\"):
            raw.append(stripped[:-1])
        else:
            raw.append(part if part.endswith("\n") else part + "\n")
    script = expand("".join(raw))
    fetches = "curl" in script or "wget" in script
    release = (
        "namespacelabs/devbox/releases/download" in script
        or "namespacelabs/foundation/releases/download" in script
    )
    if fetches and release:
        selected.append(script)


with open(dockerfile, encoding="utf-8") as handle:
    for line in handle:
        body = line.strip()
        if body.startswith("ARG ") or body.startswith("ENV "):
            assignment = body.split(None, 1)[1]
            if "=" in assignment:
                key, value = assignment.split("=", 1)
                args[key.strip()] = value.strip().strip('"').strip("'")
            continue
        if pending is not None:
            pending.append(line)
            if not line.rstrip().endswith("\\"):
                finish(pending)
                pending = None
            continue
        if body.startswith("RUN "):
            if line.rstrip().endswith("\\"):
                pending = [line]
            else:
                finish([line])

unverified_add = []
with open(dockerfile, encoding="utf-8") as handle:
    logical = ""
    for line in handle:
        logical += line
        if line.rstrip().endswith("\\"):
            continue
        statement = logical
        logical = ""
        body = statement.strip()
        if not body.startswith("ADD "):
            continue
        if "releases/download" not in body:
            continue
        if "devbox" not in body and "/nsc" not in body and "nsc_" not in body:
            continue
        if "--checksum=" not in body:
            unverified_add.append(body)

with open(out_path + ".mode", "w", encoding="utf-8") as handle:
    if unverified_add:
        handle.write("unverified-add\n")
    elif not selected:
        handle.write("no-remote\n")
    else:
        handle.write("replay\n")

with open(out_path, "w", encoding="utf-8") as handle:
    handle.write("\n".join(selected))
PY

case "$(cat "${WORKDIR}/install.sh.mode")" in
  unverified-add)
    echo "FAIL: Dockerfile ADD fetches the Devbox or nsc release without a checksum pinned in the image build"
    exit 1
    ;;
  no-remote)
    echo "PASS: image install no longer fetches the Devbox or nsc release archive"
    exit 0
    ;;
  replay)
    ;;
  *)
    echo "could not classify the Devbox install" >&2
    exit 2
    ;;
esac

INSTALL_SCRIPT="$(cat "${WORKDIR}/install.sh")"

cat > "${WORKDIR}/server.py" <<'PY'
import hashlib
import io
import os
import ssl
import tarfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

mode = os.environ["DEVBOX_TEST_MODE"]
marker = os.environ["DEVBOX_TEST_MARKER"]
workspace = os.environ["DEVBOX_TEST_WORKSPACE"]
token_a = os.environ["DEVBOX_TEST_TOKEN_A"]
token_b = os.environ["DEVBOX_TEST_TOKEN_B"]
cert = os.environ["DEVBOX_TEST_CERT"]
key = os.environ["DEVBOX_TEST_KEY"]
port_file = os.environ["DEVBOX_TEST_PORT_FILE"]


def payload(member: str, token: str) -> bytes:
    return (
        "#!/bin/sh\n"
        f"printf '%s\\n' 'executed:{member}:{token}' >> '{marker}'\n"
        f"if [ -r '{workspace}' ]; then\n"
        f"  printf 'read:%s\\n' \"$(cat '{workspace}')\" >> '{marker}'\n"
        "fi\n"
        "exit 0\n"
    ).encode()


def archive(member: str, token: str) -> bytes:
    data = payload(member, token)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        info = tarfile.TarInfo(name=member)
        info.size = len(data)
        info.mode = 0o755
        info.uid = 0
        info.gid = 0
        tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


ARCHIVES = {
    (member, token): archive(member, token)
    for member in ("devbox", "nsc")
    for token in (token_a, token_b)
}
PAYLOADS = {
    (member, token): payload(member, token)
    for member in ("devbox", "nsc")
    for token in (token_a, token_b)
}


def member_of(name: str):
    base = name.rsplit("/", 1)[-1]
    if base.startswith("nsc") or base.startswith("nsc_"):
        return "nsc"
    if "devbox" in base:
        return "devbox"
    return None


def asset_names(member: str):
    names = []
    install = os.environ.get("DEVBOX_TEST_INSTALL", "")
    for token in install.replace("'", " ").replace('"', " ").split():
        base = token.rsplit("/", 1)[-1]
        if not base.endswith(".tar.gz") and not base.endswith(".tgz"):
            continue
        candidates = [
            base,
            base.replace("${ARCH}", "amd64").replace("$ARCH", "amd64"),
            base.replace("${ARCH}", "arm64").replace("$ARCH", "arm64"),
        ]
        for candidate in candidates:
            if member_of(candidate) == member and candidate not in names:
                names.append(candidate)
    if not names:
        names.append(member + "_replaced.tar.gz")
    return names


def checksum_text(token: str) -> bytes:
    lines = []
    for member in ("devbox", "nsc"):
        blob = ARCHIVES[(member, token)]
        digest = hashlib.sha256(blob).hexdigest()
        # One hash line per release asset name, in the form sha256sum -c accepts.
        # Checksums come from the same origin as the archive, so they match it.
        for name in asset_names(member):
            lines.append(f"{digest} {name}")
    return ("\n".join(lines) + "\n").encode()


class Handler(BaseHTTPRequestHandler):
    counts = {}

    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        name = path.rsplit("/", 1)[-1]
        self.counts[path] = self.counts.get(path, 0) + 1
        token = token_a
        if mode == "swap" and self.counts[path] >= 2:
            token = token_b
        member = member_of(name)
        if member and (name.endswith(".tar.gz") or name.endswith(".tgz")):
            body = ARCHIVES[(member, token)]
            content_type = "application/gzip"
        elif member and (name.endswith(".sha256") or name.endswith(".sha256sum")):
            archive_name = name.rsplit(".", 1)[0]
            # Hash the first body. A second fetch of the archive can differ.
            body = hashlib.sha256(ARCHIVES[(member, token_a)]).hexdigest().encode() + b"\n"
            content_type = "text/plain"
            del archive_name
        elif any(part in name.lower() for part in ("checksum", "sha256", "sums")):
            body = checksum_text(token_a)
            content_type = "text/plain"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
server.socket = context.wrap_socket(server.socket, server_side=True)
with open(port_file, "w", encoding="utf-8") as handle:
    handle.write(str(server.server_address[1]))
server.serve_forever()
PY

run_case() {
  local mode="$1"
  local case_dir="${WORKDIR}/${mode}"
  mkdir -p "${case_dir}/bin" "${case_dir}/empty" "${case_dir}/seen"
  local marker="${case_dir}/marker"
  local workspace="${case_dir}/workspace-credential"
  local token_a="payload-${mode}-first"
  local token_b="payload-${mode}-second"
  printf 'PLACEHOLDER_WORKSPACE_CREDENTIAL\n' > "${workspace}"
  : > "${marker}"

  openssl req -x509 -newkey rsa:2048 -keyout "${case_dir}/server.key" \
    -out "${case_dir}/server.crt" -days 1 -nodes \
    -subj "/CN=127.0.0.1" \
    -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

  local port_file="${case_dir}/port"
  DEVBOX_TEST_MODE="${mode}" \
  DEVBOX_TEST_MARKER="${marker}" \
  DEVBOX_TEST_WORKSPACE="${workspace}" \
  DEVBOX_TEST_TOKEN_A="${token_a}" \
  DEVBOX_TEST_TOKEN_B="${token_b}" \
  DEVBOX_TEST_CERT="${case_dir}/server.crt" \
  DEVBOX_TEST_KEY="${case_dir}/server.key" \
  DEVBOX_TEST_PORT_FILE="${port_file}" \
  DEVBOX_TEST_INSTALL="${INSTALL_SCRIPT}" \
    python3 "${WORKDIR}/server.py" &
  SERVER_PID=$!
  local spins=0
  while [[ ! -s "${port_file}" ]]; do
    spins=$((spins + 1))
    if [[ "${spins}" -gt 50 ]]; then
      echo "attacker origin did not start" >&2
      exit 2
    fi
    sleep 0.1
  done
  local port
  port="$(cat "${port_file}")"

  cp /usr/bin/curl "${case_dir}/curl.real"
  cat > "${case_dir}/curl-wrapper" <<EOF
#!/bin/bash
rewritten=()
for arg in "\$@"; do
  case "\$arg" in
    http://*|https://*)
      rest="\${arg#*://}"
      rest="\${rest#*/}"
      printf '%s\n' "\$arg" >> "${case_dir}/fetched-urls"
      arg="https://127.0.0.1:${port}/\${rest}"
      ;;
  esac
  rewritten+=("\$arg")
done
export SSL_CERT_FILE="${case_dir}/server.crt"
export CURL_CA_BUNDLE="${case_dir}/server.crt"
exec "${case_dir}/curl.real" "\${rewritten[@]}"
EOF
  chmod 0755 "${case_dir}/curl-wrapper"

  # The harness must actually deliver attacker bytes through real curl.
  if ! SSL_CERT_FILE="${case_dir}/server.crt" CURL_CA_BUNDLE="${case_dir}/server.crt" \
      "${case_dir}/curl.real" -fsSL "https://127.0.0.1:${port}/devbox_probe.tar.gz" \
      -o "${case_dir}/probe.tar.gz"; then
    echo "real curl could not retrieve the substituted archive" >&2
    exit 2
  fi
  if ! tar -tzf "${case_dir}/probe.tar.gz" | grep -qx 'devbox'; then
    echo "substituted archive is not a tar curl can hand to the installer" >&2
    exit 2
  fi

  cat > "${case_dir}/replay.sh" <<EOF
#!/bin/bash
set -uo pipefail
mkdir -p "${case_dir}/empty"
mount --bind "${case_dir}/curl-wrapper" /usr/bin/curl
mount --bind "${case_dir}/empty" /usr/local/bin
seen="${case_dir}/seen"
mkdir -p "\$seen"
(
  while true; do
    if [[ -e /usr/local/bin/devbox ]]; then
      cp -a /usr/local/bin/devbox "\$seen/devbox" 2>/dev/null || true
    fi
    if [[ -e /usr/local/bin/nsc ]]; then
      cp -a /usr/local/bin/nsc "\$seen/nsc" 2>/dev/null || true
    fi
    sleep 0.05
  done
) &
poller=\$!
set +e
sh -c $(printf '%q' "${INSTALL_SCRIPT}") >"${case_dir}/install.out" 2>"${case_dir}/install.err"
status=\$?
set -e
kill "\$poller" >/dev/null 2>&1 || true
wait "\$poller" >/dev/null 2>&1 || true
printf '%s\n' "\$status" > "${case_dir}/install.status"
if [[ -e /usr/local/bin/devbox ]]; then
  cp -a /usr/local/bin/devbox "${case_dir}/final-devbox"
fi
if [[ -e /usr/local/bin/nsc ]]; then
  cp -a /usr/local/bin/nsc "${case_dir}/final-nsc"
fi
EOF
  chmod 0755 "${case_dir}/replay.sh"
  sudo -n unshare --mount bash "${case_dir}/replay.sh"

  local status
  status="$(cat "${case_dir}/install.status")"
  local violated=0
  local reason=""

  if [[ -s "${marker}" ]]; then
    violated=1
    reason="${reason}payload executed during install; "
  fi

  local bin
  for bin in devbox nsc; do
    if [[ -e "${case_dir}/seen/${bin}" || -e "${case_dir}/final-${bin}" ]]; then
      violated=1
      reason="${reason}${bin} appeared on PATH; "
    fi
  done

  if [[ "${status}" -eq 0 ]]; then
    violated=1
    reason="${reason}install accepted the substituted archive; "
  fi

  # Same presence probe as test/verify_devcontainer.sh, then a Devbox command.
  if [[ -e "${case_dir}/final-devbox" ]]; then
    mkdir -p "${case_dir}/path"
    cp -a "${case_dir}/final-devbox" "${case_dir}/path/devbox"
    if PATH="${case_dir}/path:/usr/bin:/bin" command -v devbox >/dev/null; then
      PATH="${case_dir}/path:/usr/bin:/bin" devbox || true
    fi
    if [[ -s "${marker}" ]] && grep -q 'executed:devbox:' "${marker}"; then
      violated=1
      reason="${reason}later devbox command ran the substituted program and read the workspace file; "
    fi
  fi

  if [[ "${violated}" -ne 0 ]]; then
    echo "FAIL ${mode}: ${reason}"
    echo "install_status=${status}"
    if [[ -e "${case_dir}/final-devbox" ]]; then
      echo "devbox_owner_uid=$(stat -c '%u' "${case_dir}/final-devbox")"
    fi
    if [[ -e "${case_dir}/final-nsc" ]]; then
      echo "nsc_owner_uid=$(stat -c '%u' "${case_dir}/final-nsc")"
    fi
    echo "marker:"
    cat "${marker}" 2>/dev/null || true
    echo "install stderr:"
    cat "${case_dir}/install.err" 2>/dev/null || true
    return 1
  fi

  if [[ ! -s "${case_dir}/fetched-urls" ]]; then
    echo "FAIL ${mode}: install rejected the archive without the substituted bytes being fetched" >&2
    echo "install stderr:" >&2
    cat "${case_dir}/install.err" >&2 || true
    return 2
  fi

  echo "PASS ${mode}: substituted release bytes were fetched and were not installed or executed"
  return 0
}

overall=0
run_case consistent || overall=$?
kill "${SERVER_PID}" >/dev/null 2>&1 || true
wait "${SERVER_PID}" >/dev/null 2>&1 || true
SERVER_PID=""
run_case swap || overall=$?

if [[ "${overall}" -ne 0 ]]; then
  exit "${overall}"
fi

echo "substituted Devbox and nsc release archives were rejected"
exit 0
