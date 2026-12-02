"""Bedrock transport for native Agents SDK sandbox tools."""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace

from agents import Handoff, ModelBehaviorError, ModelSettings, OpenAIChatCompletionsModel
from agents.agent_output import AgentOutputSchemaBase
from agents.items import ModelResponse, TResponseInputItem
from agents.models.chatcmpl_converter import Converter
from agents.models.interface import ModelTracing
from agents.sandbox.capabilities.tools import SandboxApplyPatchTool, ViewImageTool
from agents.tool import Tool
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from httpx2 import Request
from openai.types.chat import ChatCompletion
from openai.types.responses import ResponseCustomToolCall, ResponseFunctionToolCall, ResponsePromptParam
from .prompt_budget import MAX_REQUEST_BYTES, check_budget

class _BedrockApplyPatchCall(ResponseCustomToolCall):
    wire_arguments: str


def _wire_tool(tool: Tool) -> dict:
    if isinstance(tool, SandboxApplyPatchTool):
        return {
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description,
                "parameters": {
                    "type": "object",
                    "properties": {"patch": {"type": "string", "description": "The full patch as plain text."}},
                    "required": ["patch"],
                    "additionalProperties": False,
                },
            },
        }
    return Converter.tool_to_openai(tool)


class BedrockPatchModel(OpenAIChatCompletionsModel):
    """Run SDK function tools directly and translate freeform patches for Chat Completions."""

    async def get_response(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],
        model_settings: ModelSettings,
        tools: list[Tool],
        output_schema: AgentOutputSchemaBase | None,
        handoffs: list[Handoff],
        tracing: ModelTracing,
        previous_response_id: str | None = None,
        conversation_id: str | None = None,
        prompt: ResponsePromptParam | None = None,
    ) -> ModelResponse:
        if isinstance(input, list):
            input = [_to_chat_input(item) for item in input]
        check_budget({"system": system_instructions, "input": input,
                      "tools": [_wire_tool(tool) for tool in tools if not isinstance(tool, ViewImageTool)],
                      "extra_body": model_settings.extra_body}, MAX_REQUEST_BYTES)
        # Bedrock's tool messages carry text. Shell handles filesystem inspection
        # while the SDK's native patch tool is exposed as a JSON envelope.
        wire_tools = [tool for tool in tools if not isinstance(tool, ViewImageTool)]
        functions = [tool for tool in wire_tools if not isinstance(tool, SandboxApplyPatchTool)]
        if len(functions) != len(wire_tools):
            tool_specs = [_wire_tool(tool) for tool in wire_tools]
            tool_specs.extend(Converter.convert_handoff_tool(handoff) for handoff in handoffs)
            model_settings = replace(
                model_settings, extra_body={**(model_settings.extra_body or {}), "tools": tool_specs}
            )
        response = await super().get_response(
            system_instructions,
            input,
            model_settings,
            functions,
            output_schema,
            handoffs,
            tracing,
            previous_response_id=previous_response_id,
            conversation_id=conversation_id,
            prompt=prompt,
        )
        if len(functions) != len(wire_tools):
            response.output = [
                _to_native_patch_call(item)
                if isinstance(item, ResponseFunctionToolCall) and item.name == "apply_patch" else item
                for item in response.output
            ]
        return response

    async def _fetch_response(self, *args, **kwargs):
        # Check the raw finish reason before the pinned SDK folds it into output items.
        response = await super()._fetch_response(*args, **kwargs)
        if not isinstance(response, ChatCompletion):
            raise ModelBehaviorError("The Bedrock patcher requires non-streaming Chat Completions.")
        if len(response.choices) != 1:
            raise ModelBehaviorError("Bedrock did not complete the Terraform patch response.")
        choice, = response.choices
        message = choice.message
        finished_text = choice.finish_reason == "stop" and bool(message.content and message.content.strip())
        finished_tools = choice.finish_reason == "tool_calls" and bool(message.tool_calls)
        if message.refusal or not (
            (finished_text and not message.tool_calls)
            or (finished_tools and all(call.type == "function" for call in message.tool_calls or []))
        ):
            raise ModelBehaviorError("Bedrock did not complete the Terraform patch response.")
        return response


def _to_chat_input(item: TResponseInputItem) -> TResponseInputItem:
    if item.get("type") == "custom_tool_call" and item.get("name") == "apply_patch":
        return {
            "type": "function_call",
            "name": "apply_patch",
            "arguments": item["wire_arguments"],
            "call_id": item["call_id"],
        }
    if item.get("type") == "custom_tool_call_output":
        return {
            "type": "function_call_output",
            "call_id": item["call_id"],
            "output": item["output"],
        }
    return item


def _to_native_patch_call(item: ResponseFunctionToolCall) -> ResponseCustomToolCall:
    try:
        arguments = json.loads(item.arguments)
        if not isinstance(arguments, dict) or arguments.keys() != {"patch"} or not isinstance(arguments["patch"], str):
            raise ValueError("Expected a patch string.")
        return _BedrockApplyPatchCall(
            type="custom_tool_call",
            name="apply_patch",
            id=item.id,
            call_id=item.call_id,
            input=arguments["patch"],
            wire_arguments=item.arguments,
        )
    except ValueError as exc:
        raise ModelBehaviorError("Bedrock returned invalid arguments for the sandbox apply_patch tool.") from exc


def bedrock_signer(region: str, credentials: Credentials):
    """Sign each SDK request with current credentials from the boto3 provider chain."""
    async def sign(request: Request) -> None:
        frozen = await asyncio.to_thread(credentials.get_frozen_credentials)
        signed = AWSRequest(
            method=request.method,
            url=str(request.url),
            data=request.content,
            headers={"Content-Type": request.headers["Content-Type"]},
        )
        SigV4Auth(frozen, "bedrock", region).add_auth(signed)
        request.headers.pop("OpenAI-Organization", None)
        request.headers.pop("OpenAI-Project", None)
        request.headers.update(dict(signed.headers))

    return sign
