"""How much electricity one physical machine took on one day (UTC), by the
estimate of `app.services.power_estimate`.

Added up from the monitoring samples as they arrive
(`app.services.power_costs.add_sample`), so a month of the whole fleet is a
few hundred small rows instead of millions of samples, and it outlives
them.
"""

from __future__ import annotations

import uuid
from datetime import date

from sqlalchemy import Date, Float, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class MachinePowerDay(Base):
    __tablename__ = "machine_power_days"

    machine_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("machines.id", ondelete="CASCADE"), primary_key=True
    )
    day: Mapped[date] = mapped_column(Date, primary_key=True, index=True)
    watt_hours: Mapped[float] = mapped_column(Float, nullable=False)
    # How long of the day is counted: the time between its samples. A
    # machine that is switched off adds nothing.
    seconds: Mapped[float] = mapped_column(Float, nullable=False)
