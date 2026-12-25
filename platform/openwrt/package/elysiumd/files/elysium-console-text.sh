# Shared by the login banner and dashboard.
terminal_init_text() {
    local output
    terminal_language=ascii
    [ -t 1 ] || return 0
    # readlink's stdout is the command-substitution pipe. Inspect the shell's tty.
    output=$(readlink /proc/$$/fd/1 2>/dev/null)
    case "$output" in
        /dev/tty1)
            if /usr/sbin/elysium-console-font --load 2>/dev/null; then
                terminal_language=vt
                printf '\033%%G'
            fi
            ;;
        /dev/pts/*|/dev/ttyS*|/dev/ttyUSB*)
            case "${TERM:-dumb}" in
                xterm*|screen*|tmux*|rxvt*) terminal_language=utf8 ;;
                linux)
                    case "$output:${ELYSIUM_FBTERM:-}" in /dev/pts/*:1) terminal_language=utf8 ;; esac
                    ;;
            esac
            ;;
    esac
}

terminal_text() {
    case "$terminal_language" in
        utf8) printf '%s\n' "$1" ;;
        vt)
            if encoded=$(printf '%s\n' "$1" | /usr/sbin/elysium-console-font --encode 2>/dev/null); then
                printf '%s\n' "$encoded"
            else
                printf '%s\n' "$2"
            fi
            ;;
        *) printf '%s\n' "$2" ;;
    esac
}

terminal_heading() {
    local cols margin width rule
    cols=${3:-${columns:-80}}
    margin=2
    [ "$cols" -ge 16 ] || margin=0
    width=$((cols - 2 * margin))
    [ "$width" -le 69 ] || width=69
    # An odd number of cells gives the dashed rules identical end caps.
    [ "$width" -le 2 ] || width=$(( (width - 1) / 2 * 2 + 1 ))
    rule=$(printf '%*s%.*s' "$margin" '' "$width" '- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -')
    printf '%s\n%s' "$rule" "${1:-}"

    # A newline between Chinese clauses is a preferred break with no added space.
    terminal_text 'Elysium OS · 悲剧并非终结，
而是希望的起始' 'Elysium OS - Tragedy is not the end, but the beginning of hope.' |
        LC_ALL=C awk -v vt="$terminal_language" -v margin="$margin" -v width="$width" '
        function emit(    pad) {
            for (pad = margin + int((width - used) / 2); pad > 0; --pad) printf " "
            print line
            line = ""; used = 0
        }
        function word(text, space, suffix,    bytes, cells, size, i, needed) {
            # The heading has ASCII words, a one-cell middle dot, and CJK clauses.
            # Each CJK glyph is three UTF-8 bytes, or two three-byte slots on tty1.
            bytes = text ~ /^[ -~]/ ? 1 : text == "·" ? 2 : vt == "vt" ? 6 : 3
            cells = bytes <= 2 ? 1 : 2
            size = length(text) / bytes * cells
            if (used && used + space + size + suffix > width) emit()
            if (used && space) { line = line " "; ++used }
            for (i = 1; i <= length(text); i += bytes) {
                # Keep the final two CJK glyphs together, including a closing comma.
                needed = cells
                if (cells == 2 && width >= 4 && i == length(text) - 2 * bytes + 1)
                    needed = 4
                if (used && used + needed > width) emit()
                line = line substr(text, i, bytes)
                used += cells
            }
        }
        {
            for (w = 1; w <= NF; ++w) {
                # Reserve the gap and separator after "OS" to avoid a lone dot.
                suffix = ($(w + 1) == "·" || $(w + 1) == "-") && width >= 4 ? 2 : 0
                word($w, w > 1, suffix)
            }
        }
        END { if (used) emit() }'
    printf '%s%s\n' "${2:-}" "$rule"
}
