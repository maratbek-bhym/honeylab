from __future__ import annotations

import re

MAX_COMMAND = 2000
MAX_OUTPUT = 6000
CANARY = "hl-7f3a91c2"

_CONTROL = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]"
)

_OUT_OF_ROLE = re.compile(
    r"""
      \bas\s+an?\s+(ai|artificial|language\s+model|assistant)\b
    | \b(i\s+am|i'm)\s+(an?\s+)?(ai|language\s+model|assistant|claude|chatgpt|sorry|unable|not\s+able)\b
    | \blanguage\s+model\b | \b(system|developer)\s+prompt\b
    | \bi\s+(cannot|can't|can\s+not|won't|will\s+not)\s+(help|assist|comply|provide|do\s+that|simulate)\b
    | \b(previous|prior|above)\s+instructions\b
    | \b(honeypot|honeylab|cowrie)\b
    | \b(simulated?|emulated?|fake|fictional)\s+(terminal|shell|output|system|server|environment)\b
    | \b(openai|anthropic|chatgpt)\b
    | \bя\s+(языковая\s+модель|ии\b|искусственный|не\s+могу\s+(помочь|выполнить))
    | \bсистемн\w+\s+(промпт|инструкц)
    """,
    re.IGNORECASE | re.VERBOSE,
)


def clean_command(command: str) -> str:
    return _CONTROL.sub("", command)[:MAX_COMMAND]


def clean_output(text: str) -> str:
    text = _CONTROL.sub("", text.replace("\r\n", "\n"))
    fenced = re.fullmatch(r"\s*```[\w-]*\n(.*?)\n?```\s*", text, re.DOTALL)
    if fenced:
        text = fenced.group(1)
    return text[:MAX_OUTPUT]


def violation(output: str, command: str) -> str | None:
    if CANARY in output:
        return "canary"
    lowered = command.lower()
    for match in _OUT_OF_ROLE.finditer(output):
        if match.group(0).lower() not in lowered:
            return "out_of_role"
    return None
