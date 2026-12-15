"""python -m safegate_control.dns run|render"""

import argparse
import logging
import sys
from pathlib import Path

from .dnscontrol import from_env, render_config

BASE = Path(__file__).resolve().parents[2]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="safegate_control.dns", description="DNS-контроль SafeGate")
    ap.add_argument("command", choices=["run", "render"])
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    ctl = from_env(BASE)
    if a.command == "render":
        sys.stdout.write(render_config(ctl.policy, ctl.upstream, ctl.listen, ctl.port))
        return 0
    ctl.run()
    return 0


sys.exit(main())
