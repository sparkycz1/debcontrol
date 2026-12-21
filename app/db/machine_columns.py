"""Loading machines without their large columns.

A `Machine` row carries some forty JSON documents — container lists, disk
and network inventories, the Docker inventory, health findings — tens of
kilobytes a machine, and each one is parsed as soon as the row is loaded. A
page or a background sweep that needs every machine's name and state should
not read and parse all of that:

    select(Machine).options(*without_details())
    select(Machine).options(*without_details(Machine.health))

Only for a list. The one machine a page is about is loaded whole, and so is
anything handed on to code that may want more. Reading a column left out
raises at once (`raiseload`) instead of failing in the middle of a page.
"""

from __future__ import annotations

from functools import cache
from typing import Any

import sqlalchemy as sa
from sqlalchemy.orm import InstrumentedAttribute, defer
from sqlalchemy.orm.interfaces import LoaderOption

from app.db.models.machine import Machine

_LARGE = (sa.JSON, sa.Text, sa.LargeBinary)


@cache
def _large_columns() -> tuple[str, ...]:
    return tuple(
        attribute.key
        for attribute in sa.inspect(Machine).column_attrs
        if isinstance(attribute.columns[0].type, _LARGE)
    )


def without_details(*keep: InstrumentedAttribute[Any]) -> list[LoaderOption]:
    """Options for a `select(Machine)`: everything but the JSON, long text
    and binary columns, except those in `keep`."""
    kept = {column.key for column in keep}
    return [
        defer(getattr(Machine, name), raiseload=True)
        for name in _large_columns()
        if name not in kept
    ]
