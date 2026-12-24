"""hermes-cloud's text-only answer: hermes-answer.py's checks, pointed at the Fly install.

It reuses answer_once, prevent_mutations and main from hermes-answer.py unchanged, so the
payload checks (tools=[], store=False, no tool calls) are the same reviewed code. Only the
install and home locations differ. Confirm HERMES_HOME on the machine before deploying:
/opt/hermes/.venv/bin/python -I -c "from hermes_constants import get_hermes_home; print(get_hermes_home())"
"""

import importlib.util
import logging
import os
from pathlib import Path
import sys

INSTALL = Path("/opt/hermes")
HERMES_HOME = Path("/opt/data")  # confirm on the machine before deploying (see above)

_spec = importlib.util.spec_from_file_location("hermes_answer", Path(__file__).with_name("hermes-answer.py"))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
require = base.require


def cloud_answer(prompt, install=INSTALL, home=HERMES_HOME):
    install = install.resolve()
    home = home.resolve()
    require((install / "run_agent.py").is_file())
    sys.path.insert(0, str(install))
    sys.dont_write_bytecode = True
    logging.disable(logging.CRITICAL)
    os.environ["HERMES_SAFE_MODE"] = "1"
    os.environ["HERMES_ENABLE_PROJECT_PLUGINS"] = "0"
    os.environ["HERMES_DISABLE_LAZY_INSTALLS"] = "1"
    sys.addaudithook(base.prevent_mutations)
    from hermes_constants import get_hermes_home
    from hermes_cli.left_core_migration import installs_held
    from hermes_cli.plugins_discovery import suppress_plugin_discovery

    require(get_hermes_home().resolve() == home)
    with installs_held(), suppress_plugin_discovery():
        from agent.codex_headers import codex_cloudflare_headers
        from agent.transports.codex import ResponsesApiTransport
        from hermes_cli.auth_codex import DEFAULT_CODEX_BASE_URL, resolve_codex_runtime_credentials
        from openai import OpenAI

        def create_client(**kwargs):
            headers = codex_cloudflare_headers(kwargs["api_key"], base_url=kwargs["base_url"])
            return OpenAI(**kwargs, default_headers=headers)

        require(get_hermes_home().resolve() == home)
        runtime = resolve_codex_runtime_credentials(read_only=True)
        return base.answer_once(prompt, ResponsesApiTransport(), create_client, runtime, DEFAULT_CODEX_BASE_URL)


def main(argv, stdin, stdout, answer=cloud_answer):
    return base.main(argv, stdin, stdout, answer=answer)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], sys.stdin, sys.stdout))
