"""One stateless request through the installed Hermes Codex transport, without AIAgent."""

from contextlib import redirect_stderr, redirect_stdout
import json
import logging
import os
from pathlib import Path
import sys


MODEL = "gpt-6.2-sol"
PROVIDER = "openai-codex"
MAX_PROMPT = 16_384
MAX_ANSWER = 16_384
SUBSCRIPTION_LIMIT_EXIT = 75
PAYLOAD_FIELDS = {
    "model", "store", "instructions", "input", "reasoning", "text", "stream",
    "include", "prompt_cache_key", "extra_headers", "parallel_tool_calls", "service_tier",
    "metadata", "max_output_tokens", "context_management", "tools", "tool_choice", "timeout",
}


def require(condition):
    if not condition:
        raise RuntimeError("Hermes answer refused")


class SubscriptionLimit(Exception):
    pass


def is_subscription_limit(error):
    if getattr(error, "status_code", None) != 429:
        return False
    body = getattr(error, "body", None)
    detail = body.get("error", body) if isinstance(body, dict) else None
    return getattr(error, "code", None) == "usage_limit_reached" or (
        isinstance(detail, dict)
        and (detail.get("code") == "usage_limit_reached" or detail.get("type") == "usage_limit_reached")
    )


def answer_once(prompt, transport, create_client, runtime, endpoint):
    require(runtime.get("auth_mode") == "chatgpt" and runtime.get("base_url") == endpoint)
    credential = runtime.get("api_key")
    require(isinstance(credential, str) and credential.strip())
    payload = transport.build_kwargs(
        model=MODEL, provider=PROVIDER, base_url=endpoint, is_codex_backend=True,
        replay_encrypted_reasoning=False, tools=[], messages=[
            {"role": "system", "content": "Answer only. No tools or actions."},
            {"role": "user", "content": prompt},
        ],
    )
    require(set(payload) <= PAYLOAD_FIELDS and payload.get("model") == MODEL)
    require(payload.get("store") is False and payload.get("tools") in (None, []))
    require(payload.get("tool_choice") is None and not payload.get("parallel_tool_calls"))
    require(set(payload.get("extra_headers") or {}) <= {"x-client-request-id"})
    payload.pop("tools", None)
    payload.pop("tool_choice", None)
    payload.pop("timeout", None)
    payload["stream"] = True
    client = create_client(api_key=credential, base_url=endpoint, max_retries=0, timeout=40)
    require(str(client.base_url).rstrip("/") == endpoint.rstrip("/"))
    response = None
    try:
        with client.responses.create(**payload) as events:
            for event in events:
                require(event.type not in {"response.failed", "response.incomplete", "error"})
                item = getattr(event, "item", None)
                if item is not None:
                    require(item.type in {"message", "reasoning"})
                if event.type == "response.completed":
                    require(response is None)
                    response = event.response
    except Exception as error:
        if is_subscription_limit(error):
            raise SubscriptionLimit from None
        raise
    require(response is not None and response.status == "completed" and not response.tools)
    require(all(item.type in {"message", "reasoning"} for item in response.output))
    text = response.output_text
    require(isinstance(text, str) and 0 < len(text.strip()) <= MAX_ANSWER)
    return text.strip()


def prevent_mutations(event, args):
    # A fresh child needs no profile writes, plugin subprocesses, or Python bytecode cache.
    if event == "open":
        flags = args[2]
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            raise PermissionError("Hermes answer is read-only")
    if event == "os.mkdir" and not Path(args[0]).is_dir():
        raise PermissionError("Hermes answer is read-only")
    if event in {
        "os.remove", "os.rmdir", "os.rename", "os.chmod", "os.chown", "os.utime",
        "os.link", "os.symlink", "os.truncate", "os.exec", "os.system", "os.spawn",
        "os.startfile", "subprocess.Popen", "sqlite3.connect",
    }:
        raise PermissionError("Hermes answer is read-only")


def installed_answer(prompt):
    home = (Path(os.environ["LOCALAPPDATA"]) / "hermes").resolve()
    install = home / "hermes-agent"
    require((install / "run_agent.py").is_file())
    sys.path.insert(0, str(install))
    sys.dont_write_bytecode = True
    logging.disable(logging.CRITICAL)
    os.environ["HERMES_SAFE_MODE"] = "1"
    os.environ["HERMES_ENABLE_PROJECT_PLUGINS"] = "0"
    os.environ["HERMES_DISABLE_LAZY_INSTALLS"] = "1"
    sys.addaudithook(prevent_mutations)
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
        return answer_once(prompt, ResponsesApiTransport(), create_client, runtime, DEFAULT_CODEX_BASE_URL)


def main(argv, stdin, stdout, answer=installed_answer):
    if argv:
        return 1
    try:
        prompt = stdin.read(MAX_PROMPT + 1)
        require(len(prompt) <= MAX_PROMPT and prompt.strip())
        with open(os.devnull, "w") as quiet, redirect_stdout(quiet), redirect_stderr(quiet):
            text = answer(prompt)
        print(json.dumps({"text": text, "tools": []}), file=stdout)
        return 0
    except SubscriptionLimit:
        return SUBSCRIPTION_LIMIT_EXIT
    except (Exception, SystemExit):
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], sys.stdin, sys.stdout))
