"""The code tool's input as a model sees it, declared once for every framework whose tool
takes its arguments as a pydantic model (CrewAI, LangChain, Microsoft Agent Framework,
Agno). It is not in ``_code_tool``, which imports without pydantic."""

from __future__ import annotations

from typing import List, Literal, Optional, Sequence, Type

from pydantic import BaseModel, Field, create_model

from . import _code_tool as ct


class InputFile(BaseModel):
    """One text file written into the sandbox before the code runs."""

    path: str = Field(description=ct.PATH_HELP)
    content: str = Field(description=ct.CONTENT_HELP)


def args_model(languages: Sequence[str]) -> Type[BaseModel]:
    # The language enum names exactly the languages this tool offers.
    return create_model(
        "PlimsollCodeInput",
        code=(str, Field(description=ct.CODE_HELP)),
        language=(Literal[tuple(languages)], Field(default=languages[0], description=f'{ct.LANGUAGE_HELP} Default "{languages[0]}".')),  # type: ignore[valid-type]
        input_files=(Optional[List[InputFile]], Field(default=None, description=ct.FILES_HELP)),
    )
