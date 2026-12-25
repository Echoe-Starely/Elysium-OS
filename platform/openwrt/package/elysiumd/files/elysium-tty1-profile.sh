# Sourced by the existing login shell before it prints the tty1 overview.
case $- in *i*) ;; *) return 0 ;; esac
[ -z "${FAILSAFE:-}${SSH_CONNECTION:-}${SSH_TTY:-}" ] || return 0
[ -t 0 ] && [ -t 1 ] || return 0
[ "$(readlink /proc/self/fd/0 2>/dev/null)" = "$(readlink /proc/$$/fd/1 2>/dev/null)" ] || return 0
case "$(readlink /proc/self/fd/0 2>/dev/null)" in
    /dev/tty1)
        /usr/sbin/elysium-console-font --route-kmsg 2>/dev/null || :
        if [ -x /usr/libexec/elysium-terminal/session ] && /usr/libexec/elysium-terminal/session; then
            # The authenticated session ended on its PTY. Return to the login service.
            exit
        fi
        ;;
    /dev/pts/*)
        [ "${ELYSIUM_FBTERM:-}" = 1 ] || return 0
        printf '\033[2J\033[H'
        /usr/sbin/elysium-console-screen --once
        ;;
    *) return 0 ;;
esac

PS1='[\u@\h:$(date "+%I:%M %p") \w] \$ '
case "${TERM:-dumb}" in
    linux|xterm*|screen*|tmux*|rxvt*|vt100*)
        if [ -z "${NO_COLOR:-}" ]; then
            PS1='\[\e[92m\][\[\e[95m\]\u\[\e[33m\]@\[\e[92m\]\h:$(date "+%I:%M %p") \[\e[96m\]\w\[\e[92m\]]\[\e[0m\] \$ '
        fi
        ;;
esac
export PS1
