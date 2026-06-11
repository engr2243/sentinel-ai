"""
BaseAgent — core agentic loop shared by all Sentinel sub-agents.

Implements the ReAct pattern (Reason → Act → Observe → Reason → ...)
using the Anthropic API's tool_use / tool_result message flow.
"""
from typing import Any, Awaitable, Callable

import anthropic

from sentinel.utils.logger import get_logger

logger = get_logger(__name__)


class BaseAgent:
    def __init__(
        self,
        client: anthropic.AsyncAnthropic,
        model: str = "claude-opus-4-8",
        max_tokens: int = 8096,
    ) -> None:
        self.client = client
        self.model = model
        self.max_tokens = max_tokens

    async def _agentic_loop(
        self,
        system: str,
        initial_message: str,
        tools: list[dict[str, Any]],
        tool_handlers: dict[str, Callable[..., Awaitable[str]]],
        max_iterations: int = 25,
    ) -> str:
        """
        Core agentic loop. Sends messages to Claude, executes tool calls,
        feeds results back, and repeats until Claude signals end_turn.

        Cycle:
          1. Claude reasons and decides what tool(s) to call  (tool_use)
          2. We execute the tools and return results           (tool_result)
          3. Claude observes results and reasons again
          4. When Claude is done it returns end_turn with a text response
        """
        messages: list[dict[str, Any]] = [
            {"role": "user", "content": initial_message}
        ]

        for iteration in range(max_iterations):
            logger.debug(f"[{self.__class__.__name__}] iteration {iteration + 1}/{max_iterations}")

            response = await self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=system,
                tools=tools,  # type: ignore[arg-type]
                messages=messages,  # type: ignore[arg-type]
            )

            if response.stop_reason == "end_turn":
                text_blocks = [b for b in response.content if b.type == "text"]
                return text_blocks[0].text if text_blocks else ""

            if response.stop_reason == "tool_use":
                messages.append({"role": "assistant", "content": response.content})

                tool_results: list[dict[str, Any]] = []
                for block in response.content:
                    if block.type != "tool_use":
                        continue

                    logger.info(
                        f"[{self.__class__.__name__}] tool={block.name} "
                        f"keys={list(block.input.keys())}"
                    )

                    handler = tool_handlers.get(block.name)
                    if handler is None:
                        content = f"Error: unknown tool '{block.name}'"
                    else:
                        try:
                            content = await handler(**block.input)
                        except Exception as exc:
                            content = f"Tool error in '{block.name}': {exc}"
                            logger.error(
                                f"[{self.__class__.__name__}] {block.name} raised: {exc}"
                            )

                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": content,
                        }
                    )

                messages.append({"role": "user", "content": tool_results})

        logger.warning(f"[{self.__class__.__name__}] reached max_iterations={max_iterations}")
        return "Max iterations reached."
