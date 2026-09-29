"""
Demo launcher
=============
Starts the Scenario Server and one device agent per user, then prints the URLs
to open -- on this laptop, or on a phone sharing the same Wi-Fi.

    python run_demo.py                      # alice and bob
    python run_demo.py --users alice bob carol
    python run_demo.py --fresh              # wipe previous state first

Each device agent is the user's own smart device SD_i: it holds that user's
stored values and does every client-side computation itself. The scenario
server never sees a password, a biometric, r_i or sk_i -- which the console
at the server's own URL lets you demonstrate rather than assert.

Ctrl-C stops everything.
"""

import argparse
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(ROOT, 'src')
procs = []


def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def free(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def spawn(args, name):
    # Windows consoles often default to a legacy code page; force UTF-8 so the
    # protocol trace prints cleanly without the user setting PYTHONIOENCODING.
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    p = subprocess.Popen([sys.executable] + args, cwd=ROOT, env=env)
    procs.append((name, p))
    return p


def stop(*_):
    for name, p in procs:
        if p.poll() is None:
            p.terminate()
    for name, p in procs:
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
    print("\nStopped.")
    sys.exit(0)


def main():
    ap = argparse.ArgumentParser(description="Run the MetaverseAuth demo")
    ap.add_argument('--users', nargs='+', default=['alice', 'bob'])
    ap.add_argument('--port', type=int, default=5000, help="scenario server port")
    ap.add_argument('--device-port', type=int, default=5101, help="first device agent port")
    ap.add_argument('--data-dir', default=os.path.join(ROOT, 'data'))
    ap.add_argument('--fresh', action='store_true', help="wipe all state before starting")
    args = ap.parse_args()

    if args.fresh and os.path.isdir(args.data_dir):
        shutil.rmtree(args.data_dir, ignore_errors=True)
    os.makedirs(args.data_dir, exist_ok=True)
    # data/ is git-ignored but tracked via .gitkeep; --fresh must not delete it.
    open(os.path.join(args.data_dir, '.gitkeep'), 'a').close()

    ports = [args.port] + [args.device_port + i for i in range(len(args.users))]
    busy = [p for p in ports if not free(p)]
    if busy:
        sys.exit(f"Ports already in use: {busy}. Stop whatever is on them, or pass "
                 f"--port / --device-port.")

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    env_note = os.environ.get('METAVERSE_AUTH_DATA_DIR')
    os.environ['METAVERSE_AUTH_DATA_DIR'] = os.path.abspath(args.data_dir)

    spawn([os.path.join('src', 'server.py'), '--port', str(args.port)], 'server')
    time.sleep(2.5)

    ip = lan_ip()
    for i, user in enumerate(args.users):
        spawn([os.path.join('src', 'device_app.py'),
               '--profile', user, '--port', str(args.device_port + i),
               '--server', f"127.0.0.1:{args.port}", '--data-dir', args.data_dir], user)
    time.sleep(2.5)

    line = "=" * 68
    print(f"\n{line}\n  MetaverseAuth demo is running\n{line}")
    print(f"  Console (project this)   http://127.0.0.1:{args.port}")
    for i, user in enumerate(args.users):
        print(f"  Device: {user:<16} http://127.0.0.1:{args.device_port + i}")
    print(f"\n  From a phone on the same Wi-Fi, swap 127.0.0.1 for {ip}")
    print(f"  Console     http://{ip}:{args.port}")
    for i, user in enumerate(args.users):
        print(f"  {user:<11} http://{ip}:{args.device_port + i}")
    if env_note:
        print(f"\n  note: METAVERSE_AUTH_DATA_DIR was set to {env_note}; using {args.data_dir}")
    print(f"\n  State in {os.path.abspath(args.data_dir)}   |   Ctrl-C to stop\n{line}\n")

    try:
        while True:
            for name, p in procs:
                if p.poll() is not None:
                    print(f"[!] '{name}' exited with code {p.returncode}")
                    stop()
            time.sleep(1)
    except KeyboardInterrupt:
        stop()


if __name__ == '__main__':
    main()
