#!/bin/sh
# The far side of stand.ps1, in WSL: the echo server and, as root and with tcpdump at hand, a capture of what
# arrives. It serves until DIR/stop appears or SECONDS pass, and stops only what it started.
# usage: stand.sh DIR SECONDS
dir=$1
here=$(dirname "$0")
tmp=$(mktemp -d)
cp "$dir/fakelab" "$tmp/fakelab"
chmod +x "$tmp/fakelab"
"$tmp/fakelab" -serve 0.0.0.0:4443 -minttl 100 -open 0.0.0.0:4444 >"$dir/server.log" 2>&1 &
server=$!
dump=
if [ "$(id -u)" = 0 ] && command -v tcpdump >/dev/null 2>&1; then
	tcpdump -i eth0 -n -s 640 -B 65536 -w "$tmp/in.pcap" 'tcp dst port 4443' 2>"$dir/tcpdump.log" &
	dump=$!
fi
sleep 1
: >"$dir/ready"
i=0
while [ ! -e "$dir/stop" ] && [ "$i" -lt "$2" ]; do
	sleep 1
	i=$((i + 1))
done
if [ -n "$dump" ]; then
	sleep 1
	kill -INT "$dump"
	wait "$dump"
	python3 "$here/pcap.py" "$tmp/in.pcap" >"$dir/capture.txt" 2>&1
	echo $? >"$dir/capture.code"
fi
kill "$server"
rm -rf "$tmp"
