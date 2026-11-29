#!/bin/sh
# cc_deps.sh - $(CC_DEPS) of the Makefile: the compiler of the rules that compile and link several sources in one command.
#
# usage: sh tools/cc_deps.sh CC ARGS...     (CC ARGS is the command as the rule wrote it: cc FLAGS a.c b.c -o OUT LIBS)
#
# Runs the command unchanged.  When it succeeds and has -o OUT and C sources, it also writes OUT.d, the header dependencies of OUT (and OUT: VERSION, see below):
#     CC ARGS -MM -MP -MT OUT > OUT.d
# with every argument of the command but -o OUT and the link-only ones (-l, -L, -Wl,, -Xlinker, -pie, -static, -shared, -rdynamic, objects and
# libraries), so the same -D and -I decide which headers are read.  The Makefile includes OUT.d: the program is rebuilt when a header of one of
# its sources changes.  -MMD cannot do it in the command itself: with several sources and no -c, the compilers name the .d files after the
# sources (or, GCC 11 and clang 17, OUT-SRC.d), one per source, and the rules of several programs share sources.
# A failed dependency step only warns (the program is built; without OUT.d make does not rebuild it after a header change).
set -u
cc=$1
shift
"$cc" "$@" || exit
out= skip= nsrc=0
for a do
    shift
    if [ -n "$skip" ]; then
        [ "$skip" = o ] && out=$a
        skip=
        continue
    fi
    case $a in
    -o) skip=o; continue ;;
    -Xlinker) skip=x; continue ;;
    -l*|-L*|-Wl,*|-pie|-static|-shared|-rdynamic|*.o|*.a|*.so) continue ;;
    *.c) nsrc=$((nsrc + 1)) ;;
    esac
    set -- "$@" "$a"
done
{ [ -n "$out" ] && [ "$nsrc" -gt 0 ]; } || exit 0
# VERSION too, as the objects (the ALL_C rule of the Makefile): -DKARIDNS_VERSION comes from it, and after make set-version a program must not
# keep printing the old number (the command runs in the top directory, where VERSION is)
ver=
[ -f VERSION ] && ver="$out: VERSION"
if "$cc" "$@" -MM -MP -MT "$out" > "$out.d.tmp" 2>/dev/null; then
    [ -n "$ver" ] && printf '%s\n' "$ver" >> "$out.d.tmp"
    mv -f "$out.d.tmp" "$out.d"
else
    rm -f "$out.d.tmp"
    if [ -n "$ver" ]; then printf '%s\n' "$ver" > "$out.d"; else rm -f "$out.d"; fi
    echo "cc_deps.sh: could not write the header dependencies of $out (make will not rebuild it after a header change)" >&2
fi
exit 0
