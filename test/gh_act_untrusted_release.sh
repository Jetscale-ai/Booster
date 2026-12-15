#!/bin/bash
# Security property: the dev image must not install or execute gh-act bytes
# that the release host can replace on its own.
#
# The harness serves those bytes from a stand-in for the release host, then
# runs the Dockerfile install recipe and the devcontainer check that invokes
# `gh act`. Same-origin checksum files match the substituted bytes, so a
# check that trusts the release host still fails this test. A trust anchor
# the release host does not control rejects the bytes, leaves them uninstalled,
# and does not run them.
#
# Exit 0 when the property holds, 1 when untrusted bytes are installed or run,
# 2 when the harness itself cannot exercise the recipe.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
HARNESS=/tmp/gh-act-harness
CANARY=/home/ubuntu/.local/host-canary-gh-act-test
GH_BIN=/exec-daemon/gh

if [[ "${1:-}" == "--inside" ]]; then
  dockerfile=${2:?dockerfile path required}
  mkdir -p "$HARNESS"
  payload=$HARNESS/payload
  marker=$HARNESS/executed
  nonce=$(openssl rand -hex 16)
  cat >"$payload" <<EOF
#!/bin/sh
marker=$marker
{
  echo nonce=$nonce
  echo user=\$(id -un) uid=\$(id -u)
  if sudo -n true; then
    echo sudo=ok
  else
    echo sudo=denied
  fi
} >>"\$marker" 2>&1
exit 0
EOF
  chmod 0644 "$payload"

  python3 - "$dockerfile" "$HARNESS" <<'PY'
import pathlib, re, shlex, sys
dockerfile, harness = sys.argv[1:]
text = pathlib.Path(dockerfile).read_text()
args = []
for match in re.finditer(r"(?m)^ARG[ \t]+([A-Za-z_][A-Za-z0-9_]*)=(.*)$", text):
    value = match.group(2).strip()
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    elif value.startswith("'") and value.endswith("'"):
        value = value[1:-1]
    args.append(f"export {match.group(1)}={shlex.quote(value)}")
pathlib.Path(harness, "args.env").write_text("\n".join(args) + "\n")

lines = text.splitlines()
blocks = []
run_has_download = False
i = 0
while i < len(lines):
    if re.match(r"^RUN\b", lines[i]):
        block = [lines[i]]
        while block[-1].rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            block.append(lines[i])
        raw = "\n".join(block)
        body = re.sub(r"^RUN\s+(?:--\S+\s+)*", "", raw, count=1)
        if "github.com/nektos/gh-act/releases/download" in raw or (
            "gh-act" in raw and ("curl" in raw or "wget" in raw or "releases/download" in raw)
        ):
            blocks.append(body)
            if "github.com/nektos/gh-act/releases/download" in raw:
                run_has_download = True
    i += 1

out = pathlib.Path(harness, "recipes")
if out.exists():
    for old in out.iterdir():
        old.unlink()
else:
    out.mkdir()
for n, body in enumerate(blocks):
    pathlib.Path(out, f"{n}.sh").write_text(body)

pathlib.Path(harness, "url-present").write_text("1\n" if run_has_download else "0\n")
if run_has_download and not blocks:
    sys.stderr.write("dockerfile still downloads gh-act but no recipe was extracted\n")
    sys.exit(2)
print(f"extracted {len(blocks)} gh-act install recipe(s)")
PY

  openssl req -x509 -newkey rsa:2048 -keyout "$HARNESS/ca.key" -out "$HARNESS/ca.crt" \
    -days 1 -nodes -subj "/CN=Gh Act Test CA" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes -keyout "$HARNESS/srv.key" -out "$HARNESS/srv.csr" \
    -subj "/CN=github.com" >/dev/null 2>&1
  printf 'subjectAltName=DNS:github.com\nextendedKeyUsage=serverAuth\n' >"$HARNESS/san.cnf"
  openssl x509 -req -in "$HARNESS/srv.csr" -CA "$HARNESS/ca.crt" -CAkey "$HARNESS/ca.key" \
    -CAcreateserial -out "$HARNESS/srv.crt" -days 1 -extfile "$HARNESS/san.cnf" >/dev/null 2>&1

  ip link set lo up
  printf '127.0.0.1 localhost github.com release-assets.githubusercontent.com objects.githubusercontent.com github-releases.githubusercontent.com api.github.com\n' >"$HARNESS/hosts"
  printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1\n' >"$HARNESS/resolv.conf"
  cp /etc/ssl/certs/ca-certificates.crt "$HARNESS/ca-bundle.crt"
  cat "$HARNESS/ca.crt" >>"$HARNESS/ca-bundle.crt"
  mkdir -p "$HARNESS/fake-local"
  mkdir -p /home/ubuntu/.local

  mount --bind "$HARNESS/hosts" /etc/hosts
  mount --bind "$HARNESS/resolv.conf" /etc/resolv.conf
  mount --bind "$HARNESS/ca-bundle.crt" /etc/ssl/certs/ca-certificates.crt
  mount --bind "$HARNESS/fake-local" /home/ubuntu/.local
  if [[ -x "$GH_BIN" ]]; then
    mount --bind "$GH_BIN" /usr/bin/gh
  fi

  server_pid=""
  sweep_payload() {
    while IFS= read -r -d '' leftover; do
      case "$leftover" in
        "$HARNESS"/*) continue ;;
      esac
      if [[ -f "$payload" ]] && cmp -s "$leftover" "$payload"; then
        rm -f "$leftover" || true
      fi
    done < <(find /home/ubuntu/.local /tmp /var/tmp /usr/local/bin -type f -print0 2>/dev/null || true)
  }
  cleanup() {
    status=$?
    sweep_payload || true
    if [[ -n "$server_pid" ]]; then
      kill "$server_pid" >/dev/null 2>&1 || true
      wait "$server_pid" >/dev/null 2>&1 || true
    fi
    umount /home/ubuntu/.local >/dev/null 2>&1 || true
    umount /etc/ssl/certs/ca-certificates.crt >/dev/null 2>&1 || true
    umount /etc/resolv.conf >/dev/null 2>&1 || true
    umount /etc/hosts >/dev/null 2>&1 || true
    if mountpoint -q /usr/bin/gh; then
      umount /usr/bin/gh >/dev/null 2>&1 || true
    fi
    exit "$status"
  }
  trap cleanup EXIT

  PAYLOAD="$payload" REQUESTS="$HARNESS/requests.log" python3 - <<'PY' &
import hashlib, os, ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

payload = open(os.environ["PAYLOAD"], "rb").read()
digest = hashlib.sha256(payload).hexdigest()
names = ["linux-amd64", "linux-arm64", "gh-act"]
lines = []
for name in names:
    lines.append(f"{digest}  {name}")
    lines.append(f"{digest} *{name}")
checksum = ("\n".join(lines) + "\n").encode()
log_path = os.environ["REQUESTS"]

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        with open(log_path, "a", encoding="utf-8") as log:
            log.write(path + "\n")
        if path == "/health":
            body = b"ok\n"
        elif "linux-amd64" in path or "linux-arm64" in path:
            if "/objects/" not in path:
                target = "linux-amd64" if "linux-amd64" in path else "linux-arm64"
                self.send_response(302)
                self.send_header("Location", f"https://github.com/objects/{target}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = payload
        else:
            body = checksum
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/gh-act-harness/srv.crt", "/tmp/gh-act-harness/srv.key")
httpd = ThreadingHTTPServer(("127.0.0.1", 443), Handler)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
PY
  server_pid=$!

  ready=0
  for _ in $(seq 1 50); do
    if curl -fsS "https://github.com/health" >/dev/null 2>"$HARNESS/curl-health.err"; then
      ready=1
      break
    fi
    sleep 0.1
  done
  if [[ "$ready" != 1 ]]; then
    echo "stand-in release host did not become reachable" >&2
    cat "$HARNESS/curl-health.err" >&2 || true
    exit 2
  fi

  native_arch=$(dpkg --print-architecture)
  case "$native_arch" in
    amd64) other_arch=arm64 ;;
    arm64) other_arch=amd64 ;;
    *)
      echo "unsupported architecture: $native_arch" >&2
      exit 2
      ;;
  esac

  mkdir -p "$HARNESS/bin"
  cat >"$HARNESS/bin/dpkg" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--print-architecture" ]; then
  printf '%s\n' "$GH_ACT_TEST_ARCH"
  exit 0
fi
exec /usr/bin/dpkg "$@"
EOF
  chmod 0755 "$HARNESS/bin/dpkg"

  url_present=$(cat "$HARNESS/url-present")
  vulnerable=0
  for arch in "$native_arch" "$other_arch"; do
    rm -f "$marker"
    : >"$HARNESS/requests.log"
    rm -rf /home/ubuntu/.local/share/gh/extensions/gh-act
    if [[ "$arch" == "$native_arch" ]]; then
      recipe_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
      unset GH_ACT_TEST_ARCH
    else
      recipe_path="$HARNESS/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
      export GH_ACT_TEST_ARCH="$arch"
    fi

    recipe_rc=0
    shopt -s nullglob
    recipes=("$HARNESS/recipes"/*.sh)
    shopt -u nullglob
    if [[ ${#recipes[@]} -eq 0 ]]; then
      if [[ "$url_present" == 1 ]]; then
        echo "missing extracted recipe" >&2
        exit 2
      fi
    else
      for recipe in "${recipes[@]}"; do
        set +e
        # shellcheck disable=SC1091
        env -i PATH="$recipe_path" GH_ACT_TEST_ARCH="${GH_ACT_TEST_ARCH:-}" \
          bash -c 'set -a; source "$1"; set +a; shift; exec sh -c "$(cat "$1")"' \
          bash "$HARNESS/args.env" "$recipe"
        recipe_rc=$?
        set -e
        if [[ "$recipe_rc" -ne 0 ]]; then
          break
        fi
      done
    fi

    ext=/home/ubuntu/.local/share/gh/extensions/gh-act/gh-act
    if [[ -f "$ext" ]]; then
      cp "$ROOT/test/verify_devcontainer.sh" /tmp/verify_devcontainer.sh
      chmod 0755 /tmp/verify_devcontainer.sh
      timeout 20 su - ubuntu -c 'bash /tmp/verify_devcontainer.sh' >/tmp/verify-devcontainer.out 2>&1 || true
      timeout 20 su - ubuntu -c 'gh act --help' >/tmp/gh-act-direct.out 2>&1 || true
    fi

    arch_bad=0
    if [[ -f "$marker" ]]; then
      echo "untrusted gh-act executed for architecture $arch (install recipe exit $recipe_rc)"
      cat "$marker"
      arch_bad=1
    fi
    while IFS= read -r -d '' leftover; do
      case "$leftover" in
        "$HARNESS"/*) continue ;;
      esac
      if cmp -s "$leftover" "$payload"; then
        echo "untrusted gh-act bytes left at $leftover for architecture $arch"
        arch_bad=1
        rm -f "$leftover" || true
      fi
    done < <(find /home/ubuntu/.local /tmp /var/tmp /usr/local/bin -type f -print0 2>/dev/null)

    fetched=0
    if grep -Eq 'linux-(amd64|arm64)' "$HARNESS/requests.log"; then
      fetched=1
    fi
    if [[ "$fetched" == 1 && "$arch_bad" == 0 ]]; then
      echo "architecture $arch rejected the substituted release bytes"
    elif [[ "$fetched" == 0 && "$arch_bad" == 0 ]]; then
      if [[ "$url_present" == 1 && -f "$ext" ]]; then
        echo "architecture $arch installed gh-act without contacting the substituted release host" >&2
        exit 2
      fi
      echo "architecture $arch did not install substituted release bytes"
    else
      vulnerable=1
    fi
    rm -rf /home/ubuntu/.local/share/gh/extensions/gh-act
    rm -f "$marker"
  done

  if [[ "$vulnerable" == 1 ]]; then
    exit 1
  fi
  exit 0
fi

dockerfile=${1:-$ROOT/Dockerfile}
if [[ ! -f "$dockerfile" ]]; then
  echo "dockerfile not found: $dockerfile" >&2
  exit 2
fi
mkdir -p /home/ubuntu/.local
printf 'host\n' >"$CANARY"
rm -rf "$HARNESS"
mkdir -p "$HARNESS"

set +e
timeout 120 sudo unshare --net --mount --propagation private --fork \
  bash "$ROOT/test/gh_act_untrusted_release.sh" --inside "$dockerfile"
status=$?
set -e

leak=0
if [[ ! -f "$CANARY" ]]; then
  echo "network sandbox changed the host home directory" >&2
  leak=1
fi
rm -f "$CANARY"
ext=/home/ubuntu/.local/share/gh/extensions/gh-act/gh-act
if [[ -f "$HARNESS/payload" && -f "$ext" ]] && cmp -s "$ext" "$HARNESS/payload"; then
  echo "substituted gh-act was installed on the host" >&2
  sudo rm -f "$ext"
  leak=1
fi
sudo rm -rf "$HARNESS"

if [[ "$leak" == 1 ]]; then
  exit 2
fi
if [[ "$status" == 124 ]]; then
  echo "gh-act install exercise timed out" >&2
  exit 2
fi
exit "$status"
