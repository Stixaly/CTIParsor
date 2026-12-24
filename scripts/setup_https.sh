#!/usr/bin/env bash
# =============================================================================
# HTTPS setup helpers for `bash setup.sh --https` (issue #1440).
#
# Reuses compose.yaml's `proxy` profile and docker/nginx/default.conf without
# modifying either file. Definitions only: nothing runs at source time.
#
# Environment overrides for non-interactive automation and tests:
#   SETUP_HTTPS_HOST              DNS name, IPv4, or IPv6 (brackets optional)
#   SETUP_HTTPS_BIND              Proxy host bind address (default: 0.0.0.0)
#   SETUP_HTTPS_PORT              Proxy host port 1..65535 (default: 8443)
#   SETUP_HTTPS_CERT              Path to existing PEM certificate (needs KEY)
#   SETUP_HTTPS_KEY               Path to existing PEM private key (needs CERT)
#   SETUP_HTTPS_SELF_SIGNED       1 generate self-signed RSA-4096 cert, 0 refuse
#   SETUP_HTTPS_USER              Basic auth username (default: ctiparsor)
#   SETUP_HTTPS_PASSWORD          Basic auth password (never printed or logged)
#   SETUP_HTTPS_SKIP_DOCKER_CHECK 1 skip docker compose config / container nginx -t
#   SETUP_HTTPS_COMPOSE_TEST_CMD  Override Compose validation command
#   SETUP_HTTPS_NGINX_TEST_CMD    Override Nginx validation command
# =============================================================================

_HTTPS_COMMITTED=0
_HTTPS_ROLLED_BACK=0
_HTTPS_TMPDIR=""
_HTTPS_ENV_BACKUP=""
_HTTPS_CERTS_DIR_CREATED=0

_HTTPS_CRT_PATH="docker/nginx/certs/cti.crt"
_HTTPS_KEY_PATH="docker/nginx/certs/cti.key"
_HTTPS_HTPASSWD_PATH="docker/nginx/htpasswd"

_HTTPS_CRT_STATE="untouched"
_HTTPS_KEY_STATE="untouched"
_HTTPS_HTPASSWD_STATE="untouched"

_HTTPS_CRT_ORIG=""
_HTTPS_KEY_ORIG=""
_HTTPS_HTPASSWD_ORIG=""

_https_log_ok()   { if declare -F ok   >/dev/null 2>&1; then ok   "$*"; else echo "  [ok] $*"; fi; }
_https_log_warn() { if declare -F warn >/dev/null 2>&1; then warn "$*"; else echo "  [warn] $*" >&2; fi; }
_https_log_info() { if declare -F info >/dev/null 2>&1; then info "$*"; else echo "  -> $*"; fi; }
_https_log_err()  { if declare -F err  >/dev/null 2>&1; then err  "$*" >&2; else echo "  [error] $*" >&2; fi; }

# CRLF-safe reader for .env. Reuses setup.sh's env_value when sourced from it.
_https_env_value() {
    local key="$1"
    if declare -F env_value >/dev/null 2>&1; then
        env_value "$key"
        return 0
    fi
    local value
    value=$(grep -E "^${key}=" .env 2>/dev/null | tail -1 | cut -d'=' -f2- | tr -d '\r')
    case "$value" in
        \"*\") value=${value#\"}; value=${value%\"} ;;
        \'*\') value=${value#\'}; value=${value%\'} ;;
    esac
    printf '%s' "$value"
}

_https_trim() {
    local s="$1"
    s="${s//$'\r'/}"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}

_https_has_control_or_space() {
    local s="$1"
    [[ "$s" =~ [[:space:][:cntrl:]] ]]
}

# Validate and classify a host or bind address.
# Echoes: "ipv4:<addr>", "ipv6:<unbracketed-addr>", or "dns:<hostname>".
_https_classify_addr() {
    local input
    input=$(_https_trim "$1")
    [ -n "$input" ] || return 1
    _https_has_control_or_space "$input" && return 1
    case "$input" in
        */*|*\\*|*\?*|*\#*|*@*) return 1 ;;
    esac

    local candidate="$input"
    local bracketed=0
    if [[ "$candidate" == \[*\] ]]; then
        candidate="${candidate#\[}"
        candidate="${candidate%\]}"
        bracketed=1
    elif [[ "$candidate" == *\[* || "$candidate" == *\]* ]]; then
        return 1
    fi

    [ -n "$candidate" ] || return 1

    # IPv6 (contains ':')
    if [[ "$candidate" == *:* ]]; then
        if command -v python3 >/dev/null 2>&1; then
            if python3 -c 'import ipaddress, sys; ipaddress.IPv6Address(sys.argv[1])' "$candidate" >/dev/null 2>&1; then
                printf 'ipv6:%s' "$candidate"
                return 0
            fi
            return 1
        fi
        # Fallback regex when python3 is absent
        if [[ "$candidate" =~ ^[0-9A-Fa-f:]+$ ]] && [[ "$candidate" != *:::* ]]; then
            local stripped="${candidate#*::}"
            if [[ "$candidate" != *::* || "$stripped" != *::* ]] && [ "${#candidate}" -le 39 ]; then
                printf 'ipv6:%s' "$candidate"
                return 0
            fi
        fi
        return 1
    fi

    # Bracketed non-IPv6 is invalid
    [ "$bracketed" -eq 0 ] || return 1

    # IPv4
    if [[ "$candidate" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        local o
        for o in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
            if [ "$((10#$o))" -gt 255 ]; then
                return 1
            fi
        done
        printf 'ipv4:%s' "$candidate"
        return 0
    fi

    # Reject bare all-numeric label that looks like a malformed IPv4
    if [[ "$candidate" =~ ^[0-9.]+$ ]]; then
        return 1
    fi

    # DNS hostname (RFC 1123 style, allows single-label internal names)
    if [ "${#candidate}" -gt 253 ]; then
        return 1
    fi
    if [[ "$candidate" == .* || "$candidate" == *. || "$candidate" == *..* ]]; then
        return 1
    fi
    local IFS='.'
    local label
    for label in $candidate; do
        if [ -z "$label" ] || [ "${#label}" -gt 63 ]; then
            return 1
        fi
        if ! [[ "$label" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$ ]]; then
            return 1
        fi
    done
    printf 'dns:%s' "$candidate"
    return 0
}

_https_validate_port() {
    local p
    p=$(_https_trim "$1")
    [[ "$p" =~ ^[0-9]+$ ]] || return 1
    local num=$((10#$p))
    [ "$num" -ge 1 ] && [ "$num" -le 65535 ]
}

_https_validate_username() {
    local u="$1"
    [ -n "$u" ] || return 1
    _https_has_control_or_space "$u" && return 1
    case "$u" in
        *:*) return 1 ;;
    esac
    return 0
}

_https_cleanup_tmp() {
    if [ -n "$_HTTPS_TMPDIR" ] && [ -d "$_HTTPS_TMPDIR" ]; then
        rm -rf "$_HTTPS_TMPDIR"
    fi
    _HTTPS_TMPDIR=""
}

_https_rollback_file() {
    local path="$1" state="$2" orig="$3"
    case "$state" in
        replaced)
            if [ -n "$orig" ] && [ -f "$orig" ]; then
                cp -p "$orig" "$path" 2>/dev/null || true
            fi
            ;;
        created)
            rm -f "$path" 2>/dev/null || true
            ;;
        untouched|*)
            ;;
    esac
}

_https_rollback() {
    local rc=$?
    if [ "$_HTTPS_COMMITTED" -eq 1 ] || [ "$_HTTPS_ROLLED_BACK" -eq 1 ]; then
        _https_cleanup_tmp
        return "$rc"
    fi
    _HTTPS_ROLLED_BACK=1
    set +e

    local did_restore=0
    if [ -n "$_HTTPS_ENV_BACKUP" ] && [ -f "$_HTTPS_ENV_BACKUP" ]; then
        cp -p "$_HTTPS_ENV_BACKUP" .env 2>/dev/null && chmod 600 .env 2>/dev/null
        did_restore=1
    fi

    _https_rollback_file "$_HTTPS_CRT_PATH" "$_HTTPS_CRT_STATE" "$_HTTPS_CRT_ORIG"
    _https_rollback_file "$_HTTPS_KEY_PATH" "$_HTTPS_KEY_STATE" "$_HTTPS_KEY_ORIG"
    _https_rollback_file "$_HTTPS_HTPASSWD_PATH" "$_HTTPS_HTPASSWD_STATE" "$_HTTPS_HTPASSWD_ORIG"

    if [ "$_HTTPS_CERTS_DIR_CREATED" -eq 1 ] && [ -d "docker/nginx/certs" ]; then
        rmdir "docker/nginx/certs" 2>/dev/null || true
    fi

    _https_cleanup_tmp

    if [ "$did_restore" -eq 1 ]; then
        _https_log_warn "Rolled back .env from ${_HTTPS_ENV_BACKUP} and reverted newly written HTTPS files."
    fi
    return "$rc"
}

_https_fail() {
    _https_log_err "$*"
    _https_rollback
    exit 1
}

# Set KEY=VALUE in .env without sed escaping issues and deduplicating any
# repeated KEY= lines. Writes clean LF line endings and keeps mode 600.
_https_env_set() {
    local key="$1" val="$2"
    local tmp="${_HTTPS_TMPDIR}/env.next"
    local seen=0
    local line=""
    : > "$tmp"
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        case "$line" in
            "${key}="*)
                if [ "$seen" -eq 0 ]; then
                    printf '%s=%s\n' "$key" "$val" >> "$tmp"
                    seen=1
                fi
                ;;
            *)
                printf '%s\n' "$line" >> "$tmp"
                ;;
        esac
    done < .env
    if [ "$seen" -eq 0 ]; then
        printf '%s=%s\n' "$key" "$val" >> "$tmp"
    fi
    cp "$tmp" .env
    chmod 600 .env
}

# Deduplicate and append comma-separated items, preserving order.
_https_merge_csv() {
    local existing="$1" additions="$2"
    local result=""
    local item trimmed
    local IFS=','
    for item in $existing; do
        trimmed=$(_https_trim "$item")
        [ -n "$trimmed" ] || continue
        case ",${result}," in
            *",${trimmed},"*) ;;
            *) result="${result:+${result},}${trimmed}" ;;
        esac
    done
    for item in $additions; do
        trimmed=$(_https_trim "$item")
        [ -n "$trimmed" ] || continue
        case ",${result}," in
            *",${trimmed},"*) ;;
            *) result="${result:+${result},}${trimmed}" ;;
        esac
    done
    printf '%s' "$result"
}

# Validate cert/key pair strictly with OpenSSL.
# Args: cert_path key_path addr_kind raw_host
_https_validate_cert_pair() {
    local cert="$1" key="$2" addr_kind="$3" raw_host="$4"

    if ! openssl x509 -in "$cert" -noout >/dev/null 2>&1; then
        _https_log_err "Invalid PEM certificate: ${cert}"
        return 1
    fi

    # Empty -passin prevents blocking on encrypted keys (nginx needs unencrypted).
    if ! openssl pkey -in "$key" -passin pass: -noout >/dev/null 2>&1; then
        _https_log_err "Invalid or password-protected PEM private key: ${key}"
        return 1
    fi

    # Require RSA or EC key (compatible with ECDHE cipher suites in default.conf).
    local pub_alg
    pub_alg=$(openssl x509 -in "$cert" -noout -text 2>/dev/null | grep -m1 'Public Key Algorithm:' || true)
    case "$pub_alg" in
        *rsaEncryption*|*id-ecPublicKey*) ;;
        *)
            _https_log_err "Certificate key algorithm is not RSA or ECDSA (required by docker/nginx/default.conf)."
            return 1
            ;;
    esac

    local cert_pub_sha key_pub_sha
    cert_pub_sha=$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}')
    key_pub_sha=$(openssl pkey -in "$key" -passin pass: -pubout 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}')
    if [ -z "$cert_pub_sha" ] || [ "$cert_pub_sha" != "$key_pub_sha" ]; then
        _https_log_err "Certificate public key does not match private key."
        return 1
    fi

    if ! openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1; then
        _https_log_err "Certificate is expired: ${cert}"
        return 1
    fi

    local check_out=""
    local check_rc=0
    if [ "$addr_kind" = "ipv4" ] || [ "$addr_kind" = "ipv6" ]; then
        check_out=$(openssl x509 -in "$cert" -noout -checkip "$raw_host" 2>&1) || check_rc=$?
    else
        check_out=$(openssl x509 -in "$cert" -noout -checkhost "$raw_host" 2>&1) || check_rc=$?
    fi
    if [ "$check_rc" -ne 0 ] || ! printf '%s' "$check_out" | grep -q "does match certificate"; then
        _https_log_err "Certificate does not match host '${raw_host}' (${check_out})."
        return 1
    fi

    return 0
}

_https_write_htpasswd() {
    local user="$1" pw="$2" dst="$3"
    local tmp="${_HTTPS_TMPDIR}/htpasswd.new"
    if command -v htpasswd >/dev/null 2>&1; then
        if ! printf '%s\n' "$pw" | htpasswd -niB -C 12 "$user" > "$tmp" 2>/dev/null; then
            _https_log_err "Failed to generate bcrypt htpasswd entry."
            return 1
        fi
        local first_line=""
        IFS= read -r first_line < "$tmp" || true
        case "$first_line" in
            "${user}:\$2"*) ;;
            *)
                _https_log_err "Unexpected htpasswd output format."
                return 1
                ;;
        esac
    else
        local pw_hash
        if ! pw_hash=$(printf '%s\n' "$pw" | openssl passwd -6 -stdin 2>/dev/null); then
            _https_log_err "Failed to generate SHA-512-crypt password hash with openssl."
            return 1
        fi
        case "$pw_hash" in
            \$6\$*) ;;
            *)
                _https_log_err "Unexpected openssl passwd -6 output format."
                return 1
                ;;
        esac
        printf '%s:%s\n' "$user" "$pw_hash" > "$tmp"
    fi
    cp "$tmp" "$dst"
    rm -f "$tmp"
    chmod 644 "$dst"
}

_find_nginx_bin() {
    if command -v nginx >/dev/null 2>&1; then
        command -v nginx
        return 0
    fi
    local candidate
    for candidate in /usr/sbin/nginx /sbin/nginx; do
        if [ -x "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

_https_validate_nginx_local() {
    local nginx_bin
    nginx_bin=$(_find_nginx_bin) || return 1
    local abs_root
    abs_root="$(pwd)"
    local nginx_dir="${_HTTPS_TMPDIR}/nginx"
    mkdir -p "${nginx_dir}/temp/body" "${nginx_dir}/temp/proxy" \
             "${nginx_dir}/temp/fastcgi" "${nginx_dir}/temp/uwsgi" "${nginx_dir}/temp/scgi"

    local site_conf="${nginx_dir}/default.conf"
    local main_conf="${nginx_dir}/nginx.conf"

    # Rewrite only the container-internal paths and upstream hostname in a temp copy.
    local line=""
    : > "$site_conf"
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line//\/etc\/nginx\/certs\/cti.crt/\"${abs_root}/${_HTTPS_CRT_PATH}\"}"
        line="${line//\/etc\/nginx\/certs\/cti.key/\"${abs_root}/${_HTTPS_KEY_PATH}\"}"
        line="${line//\/etc\/nginx\/htpasswd/\"${abs_root}/${_HTTPS_HTPASSWD_PATH}\"}"
        line="${line//http:\/\/app:8000/http:\/\/127.0.0.1:8000}"
        printf '%s\n' "$line" >> "$site_conf"
    done < "docker/nginx/default.conf"

    cat > "$main_conf" <<EOF
pid "${nginx_dir}/nginx.pid";
error_log stderr warn;
events {}
http {
    client_body_temp_path "${nginx_dir}/temp/body";
    proxy_temp_path "${nginx_dir}/temp/proxy";
    fastcgi_temp_path "${nginx_dir}/temp/fastcgi";
    uwsgi_temp_path "${nginx_dir}/temp/uwsgi";
    scgi_temp_path "${nginx_dir}/temp/scgi";
    access_log off;
    include "${site_conf}";
}
EOF

    if ! "$nginx_bin" -e stderr -t -p "$nginx_dir" -c "$main_conf"; then
        return 1
    fi
    return 0
}

_https_validate_nginx_docker() {
    local abs_root
    abs_root="$(pwd)"
    local image=""
    if [ -f "compose.yaml" ]; then
        image=$(grep -E '^[[:space:]]*image:[[:space:]]*localhost/ctiparsor-nginx:' compose.yaml | head -1 | sed 's/^[[:space:]]*image:[[:space:]]*//' | tr -d '\r')
    fi
    if [ -z "$image" ] || ! docker image inspect "$image" >/dev/null 2>&1; then
        _https_log_info "Skipping nginx -t (neither local nginx nor cached proxy image found)"
        return 0
    fi
    # nginx resolves the upstream `app` while it reads the file: without an address
    # for it, a valid configuration is refused.
    docker run --rm --pull=never --network none --add-host app:127.0.0.1 \
        -v "${abs_root}/docker/nginx/default.conf:/etc/nginx/conf.d/default.conf:ro" \
        -v "${abs_root}/docker/nginx/certs:/etc/nginx/certs:ro" \
        -v "${abs_root}/docker/nginx/htpasswd:/etc/nginx/htpasswd:ro" \
        "$image" nginx -t
}

_https_default_host() {
    local allowed
    allowed=$(_https_env_value API_ALLOWED_HOSTS)
    local item trimmed
    local IFS=','
    for item in $allowed; do
        trimmed=$(_https_trim "$item")
        case "$trimmed" in
            ""|localhost|127.0.0.1|"[::1]"|::1|app|\*) ;;
            *) printf '%s' "$trimmed"; return 0 ;;
        esac
    done
    local h=""
    if command -v hostname >/dev/null 2>&1; then
        h=$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)
    fi
    h=$(_https_trim "$h")
    printf '%s' "${h:-localhost}"
}

_https_prompt_value() {
    local __out_var="$1" __prompt="$2" __default="$3" __reply=""
    if [ -t 0 ]; then
        read -r -p "  ${__prompt} [${__default}]: " __reply || __reply=""
    fi
    printf -v "$__out_var" '%s' "${__reply:-$__default}"
}

_https_apply_permissions() {
    chmod 755 docker/nginx/certs
    chmod 644 "$_HTTPS_CRT_PATH" "$_HTTPS_HTPASSWD_PATH"
    chmod 640 "$_HTTPS_KEY_PATH"

    if [ "$(id -u)" -eq 0 ]; then
        chown 0:101 "$_HTTPS_KEY_PATH"
        _https_log_ok "Set ownership 0:101 on ${_HTTPS_KEY_PATH} for unprivileged nginx"
    else
        local key_gid=""
        key_gid=$(stat -c '%g' "$_HTTPS_KEY_PATH" 2>/dev/null || stat -f '%g' "$_HTTPS_KEY_PATH" 2>/dev/null || true)
        if [ "$key_gid" != "101" ]; then
            _https_log_warn "Private key group is '${key_gid:-unknown}', not 101 (the proxy's nginx user)."
            echo "     Before starting the proxy container, run:"
            echo "       sudo chown 0:101 ${_HTTPS_KEY_PATH}"
        fi
    fi
}

setup_https_run() {
    local compose_cmd="${1:-}"

    _HTTPS_COMMITTED=0
    _HTTPS_ROLLED_BACK=0
    _HTTPS_ENV_BACKUP=""
    _HTTPS_CERTS_DIR_CREATED=0
    _HTTPS_CRT_STATE="untouched"
    _HTTPS_KEY_STATE="untouched"
    _HTTPS_HTPASSWD_STATE="untouched"
    _HTTPS_CRT_ORIG=""
    _HTTPS_KEY_ORIG=""
    _HTTPS_HTPASSWD_ORIG=""

    # Prerequisites
    if [ ! -f ".env" ]; then
        _https_log_err ".env not found — run setup.sh first."
        exit 1
    fi
    if [ ! -f "docker/nginx/default.conf" ]; then
        _https_log_err "docker/nginx/default.conf not found — cannot configure the built-in proxy."
        exit 1
    fi
    if ! command -v openssl >/dev/null 2>&1; then
        _https_log_err "openssl is required to generate and validate TLS certificates."
        exit 1
    fi
    if command -v htpasswd >/dev/null 2>&1; then
        _https_log_ok "htpasswd found (bcrypt cost 12 will be used)"
    else
        _https_log_info "htpasswd not found — falling back to openssl passwd -6 (SHA-512-crypt)"
    fi

    # Collect & validate host, bind, port
    local host_input="" bind_input="" port_input=""
    local default_host default_bind default_port
    default_host=$(_https_default_host)
    default_bind=$(_https_env_value CTI_TLS_BIND)
    default_bind="${default_bind:-0.0.0.0}"
    default_port=$(_https_env_value CTI_TLS_PORT)
    default_port="${default_port:-8443}"

    if [ "${SETUP_HTTPS_HOST+set}" = "set" ]; then
        host_input="$SETUP_HTTPS_HOST"
    else
        _https_prompt_value host_input "Hostname or IP for the HTTPS endpoint" "$default_host"
    fi
    local host_classified
    if ! host_classified=$(_https_classify_addr "$host_input"); then
        _https_log_err "Invalid hostname or IP address: '${host_input}'."
        exit 1
    fi
    local addr_kind="${host_classified%%:*}"
    local raw_host="${host_classified#*:}"
    local url_host="$raw_host"
    if [ "$addr_kind" = "ipv6" ]; then
        url_host="[${raw_host}]"
    fi

    if [ "${SETUP_HTTPS_BIND+set}" = "set" ]; then
        bind_input="$SETUP_HTTPS_BIND"
    else
        _https_prompt_value bind_input "Host bind address for the TLS proxy" "$default_bind"
    fi
    local bind_classified
    if ! bind_classified=$(_https_classify_addr "$bind_input"); then
        _https_log_err "Invalid bind address: '${bind_input}'."
        exit 1
    fi
    local bind_addr="${bind_classified#*:}"

    if [ "${SETUP_HTTPS_PORT+set}" = "set" ]; then
        port_input="$SETUP_HTTPS_PORT"
    else
        _https_prompt_value port_input "Host port for the TLS proxy" "$default_port"
    fi
    port_input=$(_https_trim "$port_input")
    if ! _https_validate_port "$port_input"; then
        _https_log_err "Invalid port '${port_input}': must be an integer between 1 and 65535."
        exit 1
    fi

    # Validate certificate option pairing before touching any file.
    local cert_src="${SETUP_HTTPS_CERT:-}"
    local key_src="${SETUP_HTTPS_KEY:-}"
    local cert_pair_supplied=0
    if [ -n "$cert_src" ] || [ -n "$key_src" ]; then
        if [ -z "$cert_src" ] || [ -z "$key_src" ]; then
            _https_log_err "Both SETUP_HTTPS_CERT and SETUP_HTTPS_KEY must be provided together."
            exit 1
        fi
        if [ ! -f "$cert_src" ] || [ ! -r "$cert_src" ]; then
            _https_log_err "Certificate file not found or unreadable: ${cert_src}"
            exit 1
        fi
        if [ ! -f "$key_src" ] || [ ! -r "$key_src" ]; then
            _https_log_err "Private key file not found or unreadable: ${key_src}"
            exit 1
        fi
        cert_pair_supplied=1
    fi

    # Decide htpasswd action before modifying anything.
    local user_set=0 pw_set=0
    [ "${SETUP_HTTPS_USER+set}" = "set" ] && user_set=1
    [ "${SETUP_HTTPS_PASSWORD+set}" = "set" ] && pw_set=1

    local htpasswd_action="preserve"
    local auth_user="ctiparsor"
    local auth_pw=""
    if [ -s "$_HTTPS_HTPASSWD_PATH" ] && [ "$user_set" -eq 0 ] && [ "$pw_set" -eq 0 ]; then
        htpasswd_action="preserve"
        local existing_user
        existing_user=$(head -n 1 "$_HTTPS_HTPASSWD_PATH" | cut -d':' -f1 | tr -d '\r')
        auth_user="${existing_user:-ctiparsor}"
    else
        htpasswd_action="write"
        if [ "$user_set" -eq 1 ]; then
            auth_user="$SETUP_HTTPS_USER"
        elif [ -t 0 ]; then
            _https_prompt_value auth_user "Nginx Basic auth username" "ctiparsor"
        else
            auth_user="ctiparsor"
        fi
        if ! _https_validate_username "$auth_user"; then
            _https_log_err "Invalid username '${auth_user}': must be non-empty and contain no ':', whitespace, or control characters."
            exit 1
        fi

        if [ "$pw_set" -eq 1 ]; then
            auth_pw="$SETUP_HTTPS_PASSWORD"
            if [ -z "$auth_pw" ]; then
                _https_log_err "SETUP_HTTPS_PASSWORD must not be empty."
                exit 1
            fi
        elif [ -t 0 ]; then
            local pw_confirm=""
            read -r -s -p "  Nginx Basic auth password for '${auth_user}': " auth_pw || auth_pw=""
            echo ""
            [ -n "$auth_pw" ] || { _https_log_err "Password must not be empty."; exit 1; }
            read -r -s -p "  Confirm password: " pw_confirm || pw_confirm=""
            echo ""
            if [ "$auth_pw" != "$pw_confirm" ]; then
                _https_log_err "Passwords do not match."
                exit 1
            fi
        else
            _https_log_err "No terminal available and SETUP_HTTPS_PASSWORD is not set."
            exit 1
        fi
    fi

    # Check cert action when no pair was supplied.
    local cert_action="preserve"
    if [ "$cert_pair_supplied" -eq 1 ]; then
        cert_action="copy"
    elif [ -f "$_HTTPS_CRT_PATH" ] && [ -f "$_HTTPS_KEY_PATH" ]; then
        cert_action="preserve"
    elif [ -f "$_HTTPS_CRT_PATH" ] || [ -f "$_HTTPS_KEY_PATH" ]; then
        _https_log_err "Only one of ${_HTTPS_CRT_PATH} / ${_HTTPS_KEY_PATH} exists. Supply both SETUP_HTTPS_CERT and SETUP_HTTPS_KEY or remove the incomplete file."
        exit 1
    else
        local gen_self="${SETUP_HTTPS_SELF_SIGNED:-}"
        if [ "$gen_self" = "0" ]; then
            _https_log_err "No existing certificate found and SETUP_HTTPS_SELF_SIGNED=0. Provide SETUP_HTTPS_CERT and SETUP_HTTPS_KEY."
            exit 1
        elif [ -z "$gen_self" ] && [ -t 0 ]; then
            local reply=""
            read -r -p "  Generate a self-signed RSA-4096 certificate for '${raw_host}'? [Y/n]: " reply || reply=""
            case "${reply:-y}" in
                [Yy]|[Yy][Ee][Ss]) cert_action="generate" ;;
                *)
                    _https_log_err "No certificate configured. Re-run with SETUP_HTTPS_CERT and SETUP_HTTPS_KEY."
                    exit 1
                    ;;
            esac
        else
            cert_action="generate"
        fi
    fi

    # Start transactional section: back up .env and install rollback trap.
    _HTTPS_TMPDIR=$(mktemp -d)
    chmod 700 "$_HTTPS_TMPDIR"

    local ts
    ts=$(date -u +%Y%m%dT%H%M%SZ)
    _HTTPS_ENV_BACKUP=".env.bak.${ts}"
    local suffix=1
    while [ -e "$_HTTPS_ENV_BACKUP" ]; do
        _HTTPS_ENV_BACKUP=".env.bak.${ts}.${suffix}"
        suffix=$((suffix + 1))
    done
    cp -p .env "$_HTTPS_ENV_BACKUP"
    chmod 600 "$_HTTPS_ENV_BACKUP"
    _https_log_ok "Backed up .env to ${_HTTPS_ENV_BACKUP}"

    trap '_https_rollback' EXIT

    if [ ! -d "docker/nginx/certs" ]; then
        mkdir -p "docker/nginx/certs"
        _HTTPS_CERTS_DIR_CREATED=1
    fi

    # Handle certificates
    case "$cert_action" in
        preserve)
            _https_log_info "Preserving existing certificate and key in docker/nginx/certs/"
            ;;
        copy)
            if [ -e "$_HTTPS_CRT_PATH" ]; then
                _HTTPS_CRT_ORIG="${_HTTPS_TMPDIR}/cti.crt.orig"
                cp -p "$_HTTPS_CRT_PATH" "$_HTTPS_CRT_ORIG"
                _HTTPS_CRT_STATE="replaced"
            else
                _HTTPS_CRT_STATE="created"
            fi
            if [ -e "$_HTTPS_KEY_PATH" ]; then
                _HTTPS_KEY_ORIG="${_HTTPS_TMPDIR}/cti.key.orig"
                cp -p "$_HTTPS_KEY_PATH" "$_HTTPS_KEY_ORIG"
                _HTTPS_KEY_STATE="replaced"
            else
                _HTTPS_KEY_STATE="created"
            fi
            if [ ! "$cert_src" -ef "$_HTTPS_CRT_PATH" ]; then
                cp "$cert_src" "$_HTTPS_CRT_PATH"
            fi
            if [ ! "$key_src" -ef "$_HTTPS_KEY_PATH" ]; then
                cp "$key_src" "$_HTTPS_KEY_PATH"
            fi
            _https_log_ok "Copied certificate and key into docker/nginx/certs/"
            ;;
        generate)
            _HTTPS_CRT_STATE="created"
            _HTTPS_KEY_STATE="created"
            local san="DNS:${raw_host}"
            if [ "$addr_kind" = "ipv4" ] || [ "$addr_kind" = "ipv6" ]; then
                san="IP:${raw_host}"
            fi
            _https_log_info "Generating self-signed RSA-4096 certificate (${san}, 365 days)..."
            if ! openssl req -x509 -newkey rsa:4096 -nodes -days 365 \
                -keyout "$_HTTPS_KEY_PATH" -out "$_HTTPS_CRT_PATH" \
                -subj "/CN=${raw_host}" \
                -addext "subjectAltName=${san}" >/dev/null 2>&1; then
                _https_fail "Failed to generate self-signed certificate."
            fi
            _https_log_ok "Self-signed certificate created"
            ;;
    esac

    if ! _https_validate_cert_pair "$_HTTPS_CRT_PATH" "$_HTTPS_KEY_PATH" "$addr_kind" "$raw_host"; then
        _https_fail "TLS certificate/key validation failed."
    fi
    _https_log_ok "Certificate and key validated for ${raw_host}"

    # Handle htpasswd
    if [ "$htpasswd_action" = "preserve" ]; then
        _https_log_info "Preserving existing ${_HTTPS_HTPASSWD_PATH}"
    else
        if [ -e "$_HTTPS_HTPASSWD_PATH" ]; then
            _HTTPS_HTPASSWD_ORIG="${_HTTPS_TMPDIR}/htpasswd.orig"
            cp -p "$_HTTPS_HTPASSWD_PATH" "$_HTTPS_HTPASSWD_ORIG"
            _HTTPS_HTPASSWD_STATE="replaced"
        else
            _HTTPS_HTPASSWD_STATE="created"
        fi
        if ! _https_write_htpasswd "$auth_user" "$auth_pw" "$_HTTPS_HTPASSWD_PATH"; then
            auth_pw=""
            _https_fail "Failed to write ${_HTTPS_HTPASSWD_PATH}."
        fi
        auth_pw=""
        _https_log_ok "Wrote ${_HTTPS_HTPASSWD_PATH} for user '${auth_user}'"
    fi

    _https_apply_permissions

    # Update .env idempotently
    local existing_hosts merged_hosts
    existing_hosts=$(_https_env_value API_ALLOWED_HOSTS)
    merged_hosts=$(_https_merge_csv "$existing_hosts" "localhost,127.0.0.1,[::1],app,${url_host}")

    local existing_auth effective_auth
    existing_auth=$(_https_env_value AUTH_MODE)
    local auth_lower
    auth_lower=$(printf '%s' "$existing_auth" | tr '[:upper:]' '[:lower:]')
    if [ -z "$auth_lower" ] || [ "$auth_lower" = "off" ]; then
        effective_auth="local"
    else
        effective_auth="$existing_auth"
    fi

    local existing_plaintext plaintext_lower
    existing_plaintext=$(_https_env_value ALLOW_PLAINTEXT_HTTP)
    plaintext_lower=$(printf '%s' "$existing_plaintext" | tr '[:upper:]' '[:lower:]')

    local existing_profiles merged_profiles
    existing_profiles=$(_https_env_value COMPOSE_PROFILES)
    merged_profiles=$(_https_merge_csv "$existing_profiles" "proxy")

    _https_env_set "CTI_BIND" "127.0.0.1"
    _https_env_set "CTI_TLS_BIND" "$bind_addr"
    _https_env_set "CTI_TLS_PORT" "$port_input"
    _https_env_set "API_ALLOWED_HOSTS" "$merged_hosts"
    _https_env_set "FORWARDED_ALLOW_IPS" "*"
    if [ "$effective_auth" != "$existing_auth" ]; then
        _https_env_set "AUTH_MODE" "$effective_auth"
    fi
    case "$plaintext_lower" in
        1|true|yes|on)
            _https_env_set "ALLOW_PLAINTEXT_HTTP" "0"
            _https_log_warn "Reset ALLOW_PLAINTEXT_HTTP from '${existing_plaintext}' to '0'"
            ;;
    esac
    _https_env_set "COMPOSE_PROFILES" "$merged_profiles"
    _https_log_ok "Updated .env (COMPOSE_PROFILES=${merged_profiles}, AUTH_MODE=${effective_auth}, CTI_BIND=127.0.0.1)"

    # Validate Compose configuration
    if [ "${SETUP_HTTPS_COMPOSE_TEST_CMD+set}" = "set" ] && [ -n "$SETUP_HTTPS_COMPOSE_TEST_CMD" ]; then
        if ! bash -c "$SETUP_HTTPS_COMPOSE_TEST_CMD"; then
            _https_fail "Compose configuration validation failed."
        fi
        _https_log_ok "Compose configuration validated"
    elif [ "${SETUP_HTTPS_SKIP_DOCKER_CHECK:-0}" = "1" ]; then
        _https_log_info "Skipping docker compose config (SETUP_HTTPS_SKIP_DOCKER_CHECK=1)"
    elif [ -n "$compose_cmd" ] && [ -f "compose.yaml" ]; then
        # shellcheck disable=SC2086
        if ! $compose_cmd config -q; then
            _https_fail "docker compose config failed."
        fi
        _https_log_ok "Compose configuration validated"
    fi

    # Validate Nginx configuration
    if [ "${SETUP_HTTPS_NGINX_TEST_CMD+set}" = "set" ] && [ -n "$SETUP_HTTPS_NGINX_TEST_CMD" ]; then
        if ! bash -c "$SETUP_HTTPS_NGINX_TEST_CMD"; then
            _https_fail "Nginx configuration validation failed."
        fi
        _https_log_ok "Nginx configuration validated"
    elif _find_nginx_bin >/dev/null 2>&1; then
        if ! _https_validate_nginx_local; then
            _https_fail "Nginx configuration test failed."
        fi
        _https_log_ok "Nginx configuration validated"
    elif [ "${SETUP_HTTPS_SKIP_DOCKER_CHECK:-0}" != "1" ] && command -v docker >/dev/null 2>&1; then
        if ! _https_validate_nginx_docker; then
            _https_fail "Nginx container configuration test failed."
        fi
    else
        _https_log_info "Skipping nginx -t (nginx binary not installed)"
    fi

    # Commit transaction
    _HTTPS_COMMITTED=1
    trap - EXIT
    _https_cleanup_tmp

    local fingerprint
    fingerprint=$(openssl x509 -in "$_HTTPS_CRT_PATH" -noout -fingerprint -sha256 | tr -d '\r')

    echo ""
    echo "────────────────────────────────────────────────────"
    echo "   HTTPS PROXY READY"
    echo "────────────────────────────────────────────────────"
    echo ""
    echo "  URL:          https://${url_host}:${port_input}"
    echo "  Certificate:  ${_HTTPS_CRT_PATH}"
    echo "  Fingerprint:  ${fingerprint}"
    echo "  Backup:       ${_HTTPS_ENV_BACKUP}"
    echo ""
    echo "  Next steps:"
    echo "    1. Start (or recreate) the stack:"
    echo "         docker compose up -d"
    echo "    2. Create the first application admin account (when AUTH_MODE uses local accounts):"
    echo "         docker compose exec app python -m api.admin create-admin --username ${auth_user}"
    echo ""
    echo "  Two-step sign-in:"
    echo "    Step 1: Nginx Basic auth gate (${_HTTPS_HTPASSWD_PATH}, user '${auth_user}')"
    echo "    Step 2: CTIParsor application login (AUTH_MODE=${effective_auth})"
    echo "    The two passwords are independent."
    echo ""
    echo "  Trust & renewal:"
    echo "    - For a self-signed certificate, share ${_HTTPS_CRT_PATH} out-of-band and"
    echo "      verify the SHA-256 fingerprint above before analysts trust it."
    echo "    - To replace or renew the certificate, supply new PEM files and re-run:"
    echo "        SETUP_HTTPS_CERT=/path/fullchain.pem SETUP_HTTPS_KEY=/path/privkey.pem bash setup.sh --https"
    echo "      (or remove the expired pair in docker/nginx/certs/ and re-run bash setup.sh --https)."
    echo ""
}
