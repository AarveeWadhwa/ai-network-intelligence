import asyncio

from contextlib import asynccontextmanager
from fastapi import FastAPI

from app.api.routes import router, monitor
from app.services.application_aggregator import aggregate_application_metrics
from app.services.metrics_storage import MetricsStorage
from app.services.process_monitor import ProcessNetworkMonitor
from app.services.report_service import ReportService


async def persist_metrics_loop(monitor, process_monitor, storage, interval_seconds=5):
    """Persist a combined system/application snapshot every few seconds."""
    while True:
        system_metrics = monitor.get_latest_metrics()
        if system_metrics is not None:
            process_metrics = process_monitor.get_latest_metrics()
            application_metrics = aggregate_application_metrics(process_metrics)
            try:
                await asyncio.to_thread(
                    storage.save_snapshot,
                    system_metrics,
                    application_metrics,
                    interval_seconds,
                )
            except Exception as error:
                print(f"Metrics persistence warning: {type(error).__name__}: {error}")
        await asyncio.sleep(interval_seconds)


@asynccontextmanager
async def lifespan(app: FastAPI):
    storage = MetricsStorage()
    process_monitor = ProcessNetworkMonitor()
    process_monitor.start()

    app.state.process_monitor = process_monitor
    app.state.metrics_storage = storage
    app.state.report_service = ReportService(storage)

    collector_task = asyncio.create_task(monitor.run())
    persistence_task = asyncio.create_task(
        persist_metrics_loop(monitor, process_monitor, storage)
    )

    print("Live system network collector started.")
    print("Live process network collector started.")
    print("Historical metrics persistence started (5-second interval).")

    try:
        yield
    finally:
        collector_task.cancel()
        persistence_task.cancel()
        await asyncio.gather(collector_task, persistence_task, return_exceptions=True)
        process_monitor.stop()
        print("All network collectors stopped.")


app = FastAPI(
    title="AI Network Intelligence Platform",
    description="Live network monitoring, analytics, anomaly detection, and AI-assisted PDF reporting",
    version="1.1.0",
    lifespan=lifespan,
)

app.include_router(router, prefix="/api")


@app.get("/")
def home():
    return {
        "message": "AI Network Intelligence Backend is running",
        "status": "active",
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}
