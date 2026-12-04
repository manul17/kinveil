# Shared additive authorized_keys synchronization helper sourced by install.sh and disable.sh.
# Keeps all non-kinveil keys untouched, ensures the vault admin public key is present,
# and removes any rotated-out previous vault admin public key (handling CRLF and key options).

sync_admin_authorized_keys() {
    local ssh_dir="$1"
    local owner_spec="$2"
    local new_key_file="$3"
    local prev_key_file="${4:-}"

    if [ ! -f "$new_key_file" ]; then
        return 0
    fi

    local new_line new_type new_blob
    new_line="$(awk '{ sub(/\r$/, ""); if (NF >= 2) { print; exit } }' "$new_key_file")"
    new_type="$(printf '%s\n' "$new_line" | awk '{ print $1 }')"
    new_blob="$(printf '%s\n' "$new_line" | awk '{ print $2 }')"
    if [ -z "$new_type" ] || [ -z "$new_blob" ]; then
        echo "Invalid staged admin SSH public key" >&2
        return 1
    fi

    local prev_type="" prev_blob=""
    if [ -n "$prev_key_file" ] && [ -f "$prev_key_file" ]; then
        prev_type="$(awk '{ sub(/\r$/, ""); if (NF >= 2) { print $1; exit } }' "$prev_key_file")"
        prev_blob="$(awk '{ sub(/\r$/, ""); if (NF >= 2) { print $2; exit } }' "$prev_key_file")"
        if [ "$prev_type" = "$new_type" ] && [ "$prev_blob" = "$new_blob" ]; then
            prev_type=""
            prev_blob=""
        fi
    fi

    if [ -L "$ssh_dir" ]; then
        echo "Refusing to modify symlinked SSH directory $ssh_dir" >&2
        return 1
    fi
    if [ ! -d "$ssh_dir" ]; then
        mkdir -p "$ssh_dir"
    fi
    chmod 0700 "$ssh_dir"
    if [ -n "$owner_spec" ]; then
        chown "$owner_spec" "$ssh_dir"
    fi

    local auth_keys="$ssh_dir/authorized_keys"
    if [ -L "$auth_keys" ]; then
        echo "Refusing to modify symlinked $auth_keys" >&2
        return 1
    fi

    local tmp
    tmp="$(mktemp "$ssh_dir/.authorized_keys.XXXXXX")"
    if [ -f "$auth_keys" ]; then
        if ! awk \
            -v new_line="$new_line" \
            -v new_type="$new_type" \
            -v new_blob="$new_blob" \
            -v prev_type="$prev_type" \
            -v prev_blob="$prev_blob" '
            function is_key_type(tok) {
                return (tok ~ /^(ssh-|ecdsa-sha2-|sk-ssh-|sk-ecdsa-sha2-)[A-Za-z0-9@._-]+$/)
            }
            function extract_key_pair(s, out,    n, i, ch, in_q, esc, tok, blob) {
                out[1] = ""
                out[2] = ""
                n = length(s)
                i = 1
                while (i <= n) {
                    while (i <= n && substr(s, i, 1) ~ /[ \t]/) i++
                    if (i > n) break
                    tok = ""
                    in_q = 0
                    esc = 0
                    while (i <= n) {
                        ch = substr(s, i, 1)
                        if (!in_q && ch ~ /[ \t]/) break
                        if (esc) {
                            tok = tok ch
                            esc = 0
                        } else if (ch == "\\" && in_q) {
                            tok = tok ch
                            esc = 1
                        } else if (ch == "\"") {
                            in_q = !in_q
                            tok = tok ch
                        } else {
                            tok = tok ch
                        }
                        i++
                    }
                    if (is_key_type(tok)) {
                        while (i <= n && substr(s, i, 1) ~ /[ \t]/) i++
                        blob = ""
                        while (i <= n && substr(s, i, 1) !~ /[ \t]/) {
                            blob = blob substr(s, i, 1)
                            i++
                        }
                        if (blob != "") {
                            out[1] = tok
                            out[2] = blob
                            return 1
                        }
                        return 0
                    }
                }
                return 0
            }
            BEGIN { found_new = 0 }
            {
                raw = $0
                sub(/\r$/, "", raw)
                trimmed = raw
                gsub(/^[ \t]+|[ \t]+$/, "", trimmed)
                if (trimmed == "" || substr(trimmed, 1, 1) == "#") {
                    print raw
                    next
                }
                if (extract_key_pair(trimmed, pair)) {
                    if (pair[1] == new_type && pair[2] == new_blob) {
                        found_new = 1
                        print raw
                        next
                    }
                    if (prev_type != "" && pair[1] == prev_type && pair[2] == prev_blob) {
                        next
                    }
                }
                print raw
            }
            END {
                if (!found_new) {
                    print new_line
                }
            }
        ' "$auth_keys" > "$tmp"; then
            rm -f "$tmp"
            echo "Failed processing $auth_keys" >&2
            return 1
        fi
    else
        printf '%s\n' "$new_line" > "$tmp"
    fi

    if [ ! -s "$tmp" ]; then
        rm -f "$tmp"
        echo "Refusing to write empty $auth_keys" >&2
        return 1
    fi
    if ! chmod 0600 "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    if [ -n "$owner_spec" ] && ! chown "$owner_spec" "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    if [ ! -f "$auth_keys" ] || ! cmp -s "$tmp" "$auth_keys"; then
        if ! mv -f "$tmp" "$auth_keys"; then
            rm -f "$tmp"
            return 1
        fi
    else
        rm -f "$tmp"
        chmod 0600 "$auth_keys"
        if [ -n "$owner_spec" ]; then
            chown "$owner_spec" "$auth_keys"
        fi
    fi
}

sync_admin_user_authorized_keys() {
    local admin_user="$1"
    local new_key_file="$2"
    local prev_key_file="${3:-}"

    ADMIN_SSH_HOME=""
    if [ ! -f "$new_key_file" ]; then
        return 0
    fi
    if [ -z "$admin_user" ]; then
        echo "ADMIN_SSH_USER is empty; cannot sync admin SSH authorized_keys" >&2
        return 1
    fi
    local passwd_entry uid gid owner_spec=""
    passwd_entry="$(getent passwd "$admin_user" 2>/dev/null || true)"
    if [ -z "$passwd_entry" ]; then
        echo "Failed resolving home directory for admin SSH user '$admin_user'" >&2
        return 1
    fi
    ADMIN_SSH_HOME="$(printf '%s\n' "$passwd_entry" | cut -d: -f6)"
    uid="$(printf '%s\n' "$passwd_entry" | cut -d: -f3)"
    gid="$(printf '%s\n' "$passwd_entry" | cut -d: -f4)"
    if [ -z "$ADMIN_SSH_HOME" ] || [ -L "$ADMIN_SSH_HOME" ] || [ ! -d "$ADMIN_SSH_HOME" ]; then
        echo "Refusing to sync authorized_keys into missing or symlinked home '$ADMIN_SSH_HOME'" >&2
        return 1
    fi
    if [ -n "$uid" ] && [ -n "$gid" ]; then
        owner_spec="${uid}:${gid}"
    fi
    sync_admin_authorized_keys "$ADMIN_SSH_HOME/.ssh" "$owner_spec" "$new_key_file" "$prev_key_file"
}
