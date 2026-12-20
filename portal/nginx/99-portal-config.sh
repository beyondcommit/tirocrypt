#!/bin/sh
set -eu

CONFIG_OUT="${PORTAL_CONFIG_OUT:-/usr/share/nginx/html/config.js}"
TEMPLATE_IN="${PORTAL_NGINX_TEMPLATE:-/opt/portal/default.conf.template}"
NGINX_CONF_OUT="${PORTAL_NGINX_CONF_OUT:-/etc/nginx/conf.d/default.conf}"

# Pure-POSIX awk JSON string escaper using ENVIRON to avoid -v backslash parsing.
# Escapes \, ", \b, \f, \n, \r, \t, control chars 0x01-0x1f as \u00xx,
# and neutralizes </script (case-insensitive) and <!-- to prevent script breakout.
json_escape() {
  LC_ALL=C __AWK_VAL="$1" awk '
    BEGIN {
      for (i = 1; i < 256; i++) {
        ord[sprintf("%c", i)] = i
      }
      s = ENVIRON["__AWK_VAL"]
      n = length(s)
      out = ""
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        code = ord[c]
        if (c == "\\") {
          out = out "\\\\"
        } else if (c == "\"") {
          out = out "\\\""
        } else if (code == 8) {
          out = out "\\b"
        } else if (code == 9) {
          out = out "\\t"
        } else if (code == 10) {
          out = out "\\n"
        } else if (code == 12) {
          out = out "\\f"
        } else if (code == 13) {
          out = out "\\r"
        } else if (code > 0 && code < 32) {
          out = out sprintf("\\u%04x", code)
        } else {
          out = out c
        }
      }
      gsub(/<\/[sS][cC][rR][iI][pP][tT]/, "<\\/script", out)
      gsub(/<!--/, "\\u003c!--", out)
      printf "\"%s\"", out
    }
  '
}

json_bool() {
  normalized=$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')
  case "$normalized" in
    true|1|yes) printf 'true' ;;
    *) printf 'false' ;;
  esac
}

brand_name="${PORTAL_BRAND_NAME:-TiroCrypt}"
brand_tagline="${PORTAL_BRAND_TAGLINE:-Enterprise Encryption Console}"
ciphertext_prefix="${PORTAL_CIPHERTEXT_PREFIX:-tc:v1:}"
token_prefix="${PORTAL_TOKEN_PREFIX:-tc_tok_}"
metric_prefix="${PORTAL_METRIC_PREFIX:-tirocrypt}"
cli_name="${PORTAL_CLI_NAME:-tirocrypt-cli}"
api_base="${PORTAL_API_BASE:-/api}"
enable_playground=$(json_bool "${PORTAL_ENABLE_PLAYGROUND:-false}")
oidc_enabled=$(json_bool "${PORTAL_OIDC_ENABLED:-false}")
oidc_issuer="${PORTAL_OIDC_ISSUER:-}"
oidc_client_id="${PORTAL_OIDC_CLIENT_ID:-}"
oidc_audience="${PORTAL_OIDC_AUDIENCE:-}"
oidc_connect_origins="${PORTAL_OIDC_CONNECT_ORIGINS:-}"
oidc_redirect_uri="${PORTAL_OIDC_REDIRECT_URI:-}"
oidc_scopes="${PORTAL_OIDC_SCOPES:-openid profile email}"

case "${PORTAL_OIDC_TOKEN_FIELD:-access_token}" in
  id_token) oidc_token_field="id_token" ;;
  *) oidc_token_field="access_token" ;;
esac

cat > "$CONFIG_OUT" <<EOF
window.__PORTAL_CONFIG__ = Object.freeze({
  brandName: $(json_escape "$brand_name"),
  brandTagline: $(json_escape "$brand_tagline"),
  ciphertextPrefix: $(json_escape "$ciphertext_prefix"),
  tokenPrefix: $(json_escape "$token_prefix"),
  metricPrefix: $(json_escape "$metric_prefix"),
  cliName: $(json_escape "$cli_name"),
  apiBase: $(json_escape "$api_base"),
  enablePlayground: ${enable_playground},
  oidcEnabled: ${oidc_enabled},
  oidcIssuer: $(json_escape "$oidc_issuer"),
  oidcClientId: $(json_escape "$oidc_client_id"),
  oidcAudience: $(json_escape "$oidc_audience"),
  oidcTokenField: $(json_escape "$oidc_token_field"),
  oidcConnectOrigins: $(json_escape "$oidc_connect_origins"),
  oidcRedirectUri: $(json_escape "$oidc_redirect_uri"),
  oidcScopes: $(json_escape "$oidc_scopes")
});
EOF

# Compute CSP connect-src additions safely (strict origin validation on raw tokens).
OIDC_CONNECT_SRC=$(LC_ALL=C __ISSUER="$oidc_issuer" __ORIGINS="$oidc_connect_origins" awk '
  function is_valid_origin(tok,    i, n, c, code) {
    if (tok !~ /^https?:\/\/[^\/?#[:space:]]+$/) return 0
    n = length(tok)
    for (i = 1; i <= n; i++) {
      c = substr(tok, i, 1)
      code = ord[c]
      if ((code > 0 && code <= 32) || code == 127) return 0
      if (c == ";" || c == "\"" || c == "'"'"'" || c == "\\" || c == "{" || c == "}") return 0
    }
    return 1
  }
  function add_origin(tok) {
    if (tok == "" || (tok in seen)) return
    seen[tok] = 1
    result = result " " tok
  }
  BEGIN {
    for (i = 1; i < 256; i++) ord[sprintf("%c", i)] = i
    result = ""

    issuer = ENVIRON["__ISSUER"]
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", issuer)
    if (issuer ~ /^https?:\/\/[^\/?#[:space:]]+/) {
      match(issuer, /^https?:\/\/[^\/?#[:space:]]+/)
      origin = substr(issuer, RSTART, RLENGTH)
      if (is_valid_origin(origin)) {
        add_origin(origin)
      } else {
        print "WARNING: ignoring invalid PORTAL_OIDC_ISSUER origin" > "/dev/stderr"
      }
    }

    origins = ENVIRON["__ORIGINS"]
    cnt = split(origins, parts, /[[:space:]]+/)
    for (i = 1; i <= cnt; i++) {
      tok = parts[i]
      if (tok == "") continue
      if (is_valid_origin(tok)) {
        add_origin(tok)
      } else {
        print "WARNING: ignoring invalid PORTAL_OIDC_CONNECT_ORIGINS entry: " tok > "/dev/stderr"
      }
    }

    printf "%s", result
  }
')

# Validate and normalize VAULT_UPSTREAM_URL (strip trailing slash and unsafe header/config chars).
VAULT_UPSTREAM_URL=$(LC_ALL=C __VAL="${VAULT_UPSTREAM_URL:-http://tirocrypt:8200}" awk '
  BEGIN {
    for (i = 1; i < 256; i++) ord[sprintf("%c", i)] = i
    s = ENVIRON["__VAL"]
    out = ""
    n = length(s)
    for (i = 1; i <= n; i++) {
      c = substr(s, i, 1)
      code = ord[c]
      if (code > 0 && code <= 32) continue
      if (code == 127) continue
      if (c == ";" || c == "\"" || c == "'"'"'" || c == "\\") continue
      out = out c
    }
    sub(/\/+$/, "", out)
    printf "%s", out
  }
')

case "$VAULT_UPSTREAM_URL" in
  http://*|https://*) ;;
  *)
    echo "ERROR: VAULT_UPSTREAM_URL must start with http:// or https:// (got: '$VAULT_UPSTREAM_URL')" >&2
    exit 1
    ;;
esac

ssl_verify_raw=$(printf '%s' "${VAULT_UPSTREAM_SSL_VERIFY:-on}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')
case "$ssl_verify_raw" in
  on|true|1|yes) VAULT_UPSTREAM_SSL_VERIFY="on" ;;
  off|false|0|no) VAULT_UPSTREAM_SSL_VERIFY="off" ;;
  *)
    echo "ERROR: VAULT_UPSTREAM_SSL_VERIFY must be 'on' or 'off' (got: '${VAULT_UPSTREAM_SSL_VERIFY:-}')" >&2
    exit 1
    ;;
esac

ca_cert_clean=$(LC_ALL=C __VAL="${VAULT_UPSTREAM_CA_CERT:-}" awk '
  BEGIN {
    for (i = 1; i < 256; i++) ord[sprintf("%c", i)] = i
    s = ENVIRON["__VAL"]
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
    n = length(s)
    for (i = 1; i <= n; i++) {
      c = substr(s, i, 1)
      code = ord[c]
      if ((code > 0 && code <= 32) || code == 127 || c == "#" || c == "{" || c == "}" || c == ";" || c == "\"" || c == "'"'"'" || c == "\\") {
        print "ERROR: VAULT_UPSTREAM_CA_CERT contains disallowed character" > "/dev/stderr"
        exit 1
      }
    }
    printf "%s", s
  }
')

if [ -n "$ca_cert_clean" ]; then
  PROXY_SSL_TRUSTED_CERT_DIRECTIVE="proxy_ssl_trusted_certificate ${ca_cert_clean};"
else
  PROXY_SSL_TRUSTED_CERT_DIRECTIVE=""
fi

export VAULT_UPSTREAM_URL
export VAULT_UPSTREAM_SSL_VERIFY
export PROXY_SSL_TRUSTED_CERT_DIRECTIVE
export OIDC_CONNECT_SRC

envsubst '${VAULT_UPSTREAM_URL} ${VAULT_UPSTREAM_SSL_VERIFY} ${PROXY_SSL_TRUSTED_CERT_DIRECTIVE} ${OIDC_CONNECT_SRC}' \
  < "$TEMPLATE_IN" > "$NGINX_CONF_OUT"
