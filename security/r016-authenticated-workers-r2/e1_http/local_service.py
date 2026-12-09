"""E1-only launcher overlay; historical R016 CI_GIT files remain unchanged."""
import faulthandler
import json
import os
from pathlib import Path
import signal
import sys
import threading


def phase(name):
    print("R007B_PHASE=" + name, flush=True)


def watch_parent(fd):
    try:
        while os.read(fd, 64):
            pass
    finally:
        os.close(fd)
        os._exit(0)


def launch(code, work, config, parent_fd):
    faulthandler.enable()
    faulthandler.register(signal.SIGUSR1, all_threads=True)
    phase("stack_dump_ready")
    threading.Thread(target=watch_parent, args=(parent_fd,), daemon=True).start()
    sys.path.insert(0, str(code))
    phase("importing_service")
    schema = json.loads(config.read_text())["schema"]
    if "local_classes_r014" in schema:
        import SERVICE_R014 as service
    elif "result_contract" in schema:
        import SERVICE_R013 as service
    else:
        import SERVICE_C71 as service

    project_root = Path(os.environ["P1_E1_RUNTIME_ROOT"]).resolve()
    sys.path.insert(0, str(project_root))
    from p1.http_deadline import HardenedHTTPServer

    class E1HTTPServer(HardenedHTTPServer):
        def server_bind(self):
            phase("binding_loopback")
            super().server_bind()
            phase("bound_loopback")

        def server_activate(self):
            super().server_activate()
            phase("listening")

    service.HTTPServer = E1HTTPServer
    phase("initializing_hardened_service")
    service.serve(work, config)


if __name__ == "__main__":
    launch(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4]))
