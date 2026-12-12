import asyncio

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from starlette.concurrency import run_in_threadpool

from app.schemas.report import ReportRequest
from app.services.application_aggregator import aggregate_application_metrics
from app.services.network_monitor import NetworkMonitor


router = APIRouter()
monitor = NetworkMonitor()


@router.get("/network/metrics")
def get_network_metrics():
    return monitor.get_latest_metrics()


@router.get("/network/processes")
def get_process_metrics(request: Request):
    process_monitor = request.app.state.process_monitor
    return process_monitor.get_latest_metrics()


@router.get("/network/applications")
def get_application_metrics(request: Request):
    process_monitor = request.app.state.process_monitor
    return aggregate_application_metrics(process_monitor.get_latest_metrics())


@router.get("/reports/status")
def get_report_status(request: Request):
    """Show whether historical samples are being collected for report generation."""
    return request.app.state.metrics_storage.get_status()


@router.post("/reports/generate")
async def generate_network_report(payload: ReportRequest, request: Request):
    """Generate and download a PDF network intelligence report."""
    try:
        output_path, metadata = await run_in_threadpool(
            request.app.state.report_service.generate,
            payload.period_minutes,
        )
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except Exception as error:
        # Keep internal stack traces out of the API response.
        print(f"Report generation failed: {type(error).__name__}: {error}")
        raise HTTPException(status_code=500, detail="Report generation failed. Check the backend terminal for details.") from error

    headers = {
        "X-Report-Sample-Count": str(metadata["sample_count"]),
        "X-Report-Anomaly-Count": str(metadata["anomaly_count"]),
        "X-Report-AI-Status": metadata["ai_status"],
    }
    return FileResponse(
        path=output_path,
        media_type="application/pdf",
        filename=metadata["filename"],
        headers=headers,
    )


@router.websocket("/network/live")
async def live_network_metrics(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            metrics = monitor.get_latest_metrics()
            if metrics is not None:
                await websocket.send_json(metrics)
            await asyncio.sleep(1)
    except WebSocketDisconnect:
        print("Client disconnected from live monitoring.")
