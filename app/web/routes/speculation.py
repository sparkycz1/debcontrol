"""Speculation rules: the browser fetches a page as soon as the pointer
rests on its link (`eagerness: moderate`), so the click shows it at once.

Delivered as the `Speculation-Rules` response header on signed-in HTML
pages (`app.main`), pointing here — never inline, which the CSP would need
`'inline-speculation-rules'` for. Prefetch only, never prerender: a
prerendered page would run its scripts (live sockets, polling panels)
for a page the person may never open. Only same-site GET links, minus
sign-out, downloads, exports, the API and the terminal; a link can opt out
with `data-no-prefetch`. A browser without speculation rules ignores the
header.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from app.auth.dependencies import get_current_user

router = APIRouter()

PATH = "/speculation-rules.json"
MEDIA_TYPE = "application/speculationrules+json"

RULES: dict[str, Any] = {
    "prefetch": [
        {
            "source": "document",
            "where": {
                "and": [
                    {"href_matches": "/*"},
                    {
                        "not": {
                            "href_matches": [
                                "/logout",
                                "/api/*",
                                "/static/*",
                                "/terminals*",
                                "/*/terminal*",
                                "/*/export*",
                                "/*/download*",
                                "/*/attachments/*",
                                "/*.md",
                                "/*.json",
                                "/*.csv",
                                "/*.tar*",
                            ]
                        }
                    },
                    {"not": {"selector_matches": "[data-no-prefetch], [download], [target]"}},
                ]
            },
            "eagerness": "moderate",
        }
    ]
}


@router.get(PATH, include_in_schema=False, dependencies=[Depends(get_current_user)])
async def speculation_rules() -> JSONResponse:
    """The same for everyone signed in: it names no page, only patterns."""
    return JSONResponse(
        RULES, media_type=MEDIA_TYPE, headers={"Cache-Control": "private, max-age=3600"}
    )
