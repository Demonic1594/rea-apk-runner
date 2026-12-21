#!/bin/bash
# The captures of build 19 (the capture asked for from Java) of one process, laid out and replayed.
#
#   replay19.sh PID [NATIVE ...]      (default natives: beginauthorization authorize begin queue)
#     layout.py PID (the pieces complete?), the application's uid as it is in the capture (capobj.py: the ApplicationInfo
#     objects), then every native's first call with replay.sh --call, a fetch log beside it (out/b19-PID-NATIVE.fetch),
#     the device's own id (AIDSRC=real: the emulator answers Settings.Secure.getString with it).
# The emulator calls the native from the saved state of the thread that was about to let it run (x0 = its JNIEnv, x2 .. the
# arguments as the phone's handles): what ctx.py --call --keep-args --real-env --real-lr do.
set -u
cd /tmp/opencode/cap201 || exit 1
. /tmp/opencode/venv/bin/activate
PID="${1:?the pid}"; shift
NATIVES=("$@"); [ ${#NATIVES[@]} -gt 0 ] || NATIVES=(beginauthorization authorize begin queue)
python3 layout.py "$PID" | head -n 24
STEM0="cap192/$PID/cap-$PID-1-"
UID="$(python3 capobj.py "${STEM0}authorize" findclass android.app.ApplicationInfo 2>/dev/null | grep -oE '\b1[0-9]{4}\b' | sort | uniq -c | sort -rn | head -n 1 | awk '{print $2}')"
AID="$(grep -a 'getString(android_id)' /sdcard/KawaiiDebug/minihook.log | tail -n 1 | sed -E 's/.*the device says "([0-9a-f]+)".*/\1/')"
echo "pid $PID: uid ${UID:-?} (from the ApplicationInfo objects), the device's id is ${#AID} character(s)"
for n in "${NATIVES[@]}"; do
    case "$n" in
        authorize) a=0x1386adc;; beginauthorization) a=0x13842a0;; authorizationvalid) a=0x1388b9c;;
        bootstrap) a=0x13896b4;; install) a=0x1380eec;; begin) a=0x138225c;; queue) a=0x1382a24;;
        *) echo "no address for $n"; continue;;
    esac
    [ -r "cap192/$PID/cap-$PID-1-$n.ctx.json" ] || { echo "--- $n: no capture"; continue; }
    NATIVE="$n" STEM="cap192/$PID/cap-$PID-1-$n" AIDSRC=real timeout 1800 bash replay.sh "b19-$PID-$n" "$a" --quiet --no-io --max-instructions 900000000 ${UID:+--uid "$UID"} \
        --fetchlog "out/b19-$PID-$n.fetch" --fetch-light > /dev/null 2>&1
    echo "--- $n at $a: $(grep -a '^RESULT' "out/b19-$PID-$n.out" | sed -E 's/message=[0-9a-f]+//' | cut -c1-120) | fetches $(($(wc -l < "out/b19-$PID-$n.fetch" 2>/dev/null) - 1))"
done
