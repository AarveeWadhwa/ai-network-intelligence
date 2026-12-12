from pydantic import BaseModel, Field


class ReportRequest(BaseModel):
    period_minutes: int = Field(default=60, ge=1, le=10080, description="Look-back period for the report, from 1 minute to 7 days.")
