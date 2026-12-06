# watch2.py STREAMS CMD...: STREAMS = out|err|both: which of stdout/stderr get the pty (the other a pipe).
# Progress rule under test: a progress line (ANSI stripped, split on CR/LF, rates and ETAs dropped) not seen before.
import os, pty, sys, time, re, subprocess, fcntl, termios, struct, select
streams, cmd = sys.argv[1], sys.argv[2:]
master, slave = pty.openpty()
fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
r, w = os.pipe()
out = slave if streams in ("out", "both") else w
err = slave if streams in ("err", "both") else w
t0 = time.time()
p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True)
os.close(slave); os.close(w)
ansi = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]")
rate = re.compile(rb"\d+(\.\d+)?\s*[kKMGT]?i?B/s|\b\d+s\b|\b\d+ s\b")
seen, buf = set(), {master: b"", r: b""}
last_new, maxgap, gapat, new = t0, 0.0, 0.0, 0
pipe_text = b""
fds = [master, r]
stop = float(os.environ.get("STOPAFTER", "0"))
while fds:
    if stop and time.time() - t0 > stop:
        p.kill(); break
    ready, _, _ = select.select(fds, [], [], 1.0)
    for fd in ready:
        try: data = os.read(fd, 65536)
        except OSError: data = b""
        if not data: fds.remove(fd); continue
        if fd == r: pipe_text += data
        buf[fd] += data
        parts = re.split(rb"[\r\n]", ansi.sub(b"", buf[fd]))
        buf[fd] = b""  # lines are whole per read in practice; partial lines count as their own text
        now = time.time()
        for line in parts:
            key = (fd, rate.sub(b"", line).strip())
            if key[1] and key not in seen:
                seen.add(key); new += 1
                g = now - last_new
                if g > maxgap: maxgap, gapat = g, now - t0
                last_new = now
rc = p.wait()
print("PIPE TAIL:", pipe_text[-300:])
print(f"SUMMARY streams={streams} rc={rc} elapsed={time.time()-t0:.1f}s newlines={new} max_gap_between_new={maxgap:.1f}s ending_at={gapat:.1f}s tail_gap={time.time()-last_new:.1f}s")
