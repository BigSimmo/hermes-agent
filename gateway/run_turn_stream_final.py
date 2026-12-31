"""The gateway's own send of a turn's final reply, when the stream consumer did not deliver it."""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger("gateway.run")


class GatewayTurnStreamFinalMixin:
    """Edits and checks for a final reply that the gateway sends after a stream."""

    @staticmethod
    def _run_agent_guarded_final(consumer, text: Any) -> Any:
        """``text`` checked together with what the stream already showed this turn, for a send of our own."""
        check = getattr(consumer, "guarded_final", None)
        out = check(text) if callable(check) and isinstance(text, str) else text
        return out if isinstance(out, str) else text

    async def _run_agent_edit_streamed_message(
        self, _sc, source, response, content, *, _sk, ok, fail_result: str, fail_exc: str,
    ) -> None:
        """Edit the stream consumer's message in place with ``content``; on success mark
        ``response["already_sent"]`` and log ``ok``. A returned failure logs ``fail_result`` as
        ``(session, error)`` and an exception logs ``fail_exc`` as ``(session, exc)``; either way
        ``already_sent`` stays unset so the normal final send delivers the content."""
        try:
            _res = await _sc.adapter.edit_message(
                chat_id=source.chat_id, message_id=_sc.message_id, content=content, finalize=True,
            )
        except Exception as _edit_err:
            logger.warning(fail_exc, _sk, _edit_err)
            return
        if not getattr(_res, "success", True):
            logger.warning(fail_result, _sk, getattr(_res, "error", None))
            return
        response["already_sent"] = True
        logger.info(*ok)
